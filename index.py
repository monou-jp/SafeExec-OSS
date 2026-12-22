#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# SafeExec - コマンド実行ツール
# Copyright (C) 2026 門王 (https://monou.jp)
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as
# published by the Free Software Foundation, either version 3 of the
# License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""SafeExec: 許可したコマンドだけを Web ブラウザから実行するための軽量ツール。

使い方は ``python index.py --help`` を参照してください。
スタンドアロン / CGI / WSGI のいずれの形態でも動作します。
"""

import argparse
import base64
import concurrent.futures
import datetime
import getpass
import hashlib
import hmac
import json
import locale
import logging
import os
import platform
import secrets
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time

import jinja2
import bottle
from bottle import Bottle, HTTPResponse, redirect, request, response

__version__ = "1.3.0"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CONFIG_FILE = os.path.join(BASE_DIR, "config.json")

SESSION_COOKIE = "safeexec_session"
PBKDF2_ALGORITHM = "pbkdf2_sha256"
PBKDF2_ITERATIONS = 600_000

# 公開リポジトリのサンプルなどに含まれる、使用を拒否するパスワード
INSECURE_PASSWORDS = {"", "adminpass", "changeme", "password", "admin"}

DEFAULT_CONFIG = {
    # 認証: PASSWORD_HASH (推奨) か PASSWORD (平文・非推奨) のどちらかを設定する
    "PASSWORD_HASH": "",
    "PASSWORD": "",
    # セッション署名用の鍵。未設定の場合はパスワード情報から導出する
    "SECRET_KEY": "",
    "ALLOWED_COMMANDS": {},
    "CGI_MODE": False,
    "HOST": "127.0.0.1",
    "PORT": 8082,
    "LOG_FILE": "safeexec.log",
    "COMMAND_TIMEOUT": 60,
    "MAX_OUTPUT_BYTES": 1024 * 1024,
    "OUTPUT_ENCODING": "",
    "SESSION_LIFETIME": 8 * 60 * 60,
    "COOKIE_SECURE": "auto",
    "LOGIN_MAX_ATTEMPTS": 5,
    "LOGIN_LOCKOUT_SECONDS": 15 * 60,
    "LOCKOUT_FILE": "safeexec_lockout.json",
    "TRUST_PROXY_HEADERS": False,
    "ENABLE_ENVINFO": True,
    "DEMO_MODE": False,
    "DEBUG": False,
}


class ConfigError(Exception):
    """設定ファイルの不備を表す例外"""


# ======================================================================
# 設定
# ======================================================================

class CommandSpec:
    """実行を許可された 1 つのコマンド定義"""

    def __init__(self, label, command, shell, timeout, cwd, description):
        self.label = label
        self.command = command
        self.shell = shell
        self.timeout = timeout
        self.cwd = cwd
        self.description = description

    @property
    def display(self):
        if isinstance(self.command, list):
            return " ".join(shlex.quote(c) for c in self.command)
        return self.command


class Settings:
    """検証済みの設定値を保持する"""

    def __init__(self, raw, config_path=None):
        if not isinstance(raw, dict):
            raise ConfigError("設定ファイルのトップレベルは JSON オブジェクトである必要があります")
        unknown = set(raw) - set(DEFAULT_CONFIG)
        cfg = dict(DEFAULT_CONFIG)
        cfg.update(raw)
        self.raw = cfg
        self.unknown_keys = sorted(unknown)
        self.config_path = config_path
        self.config_dir = os.path.dirname(os.path.abspath(config_path)) if config_path else BASE_DIR

        self.password_hash = _as_str(cfg["PASSWORD_HASH"], "PASSWORD_HASH")
        self.password = _as_str(cfg["PASSWORD"], "PASSWORD")
        if self.password_hash:
            _parse_password_hash(self.password_hash)  # 書式チェック
            self.credential = self.password_hash
        elif self.password:
            if self.password in INSECURE_PASSWORDS or len(self.password) < 8:
                raise ConfigError(
                    "PASSWORD が初期値または短すぎます (8 文字以上必要)。"
                    "`python index.py --hash-password` で PASSWORD_HASH を生成して設定してください"
                )
            self.credential = "plain:" + self.password
        else:
            raise ConfigError(
                "PASSWORD_HASH (推奨) または PASSWORD が設定されていません。"
                "`python index.py --hash-password` でハッシュを生成できます"
            )

        secret = _as_str(cfg["SECRET_KEY"], "SECRET_KEY")
        # パスワードを変更すると既存のセッションはすべて無効になる
        self.signing_key = hashlib.sha256(
            ("safeexec-session-v1\0" + secret + "\0" + self.credential).encode("utf-8")
        ).digest()

        self.cgi_mode = _as_bool(cfg["CGI_MODE"], "CGI_MODE")
        self.host = _as_str(cfg["HOST"], "HOST") or "127.0.0.1"
        self.port = _as_int(cfg["PORT"], "PORT", 1, 65535)
        self.log_file = self.resolve_path(cfg["LOG_FILE"])
        self.command_timeout = _as_int(cfg["COMMAND_TIMEOUT"], "COMMAND_TIMEOUT", 1)
        self.max_output_bytes = _as_int(cfg["MAX_OUTPUT_BYTES"], "MAX_OUTPUT_BYTES", 1024)
        self.output_encoding = _as_str(cfg["OUTPUT_ENCODING"], "OUTPUT_ENCODING")
        self.session_lifetime = _as_int(cfg["SESSION_LIFETIME"], "SESSION_LIFETIME", 60)
        cookie_secure = cfg["COOKIE_SECURE"]
        if cookie_secure not in ("auto", True, False):
            raise ConfigError('COOKIE_SECURE は "auto" / true / false のいずれかを指定してください')
        self.cookie_secure = cookie_secure
        self.login_max_attempts = _as_int(cfg["LOGIN_MAX_ATTEMPTS"], "LOGIN_MAX_ATTEMPTS", 0)
        self.login_lockout_seconds = _as_int(cfg["LOGIN_LOCKOUT_SECONDS"], "LOGIN_LOCKOUT_SECONDS", 0)
        self.lockout_file = self.resolve_path(cfg["LOCKOUT_FILE"])
        self.trust_proxy_headers = _as_bool(cfg["TRUST_PROXY_HEADERS"], "TRUST_PROXY_HEADERS")
        self.enable_envinfo = _as_bool(cfg["ENABLE_ENVINFO"], "ENABLE_ENVINFO")
        self.demo_mode = _as_bool(cfg["DEMO_MODE"], "DEMO_MODE") or os.path.exists(
            os.path.join(self.config_dir, "demo.flag")
        )
        self.debug = _as_bool(cfg["DEBUG"], "DEBUG")
        self.commands = self._parse_commands(cfg["ALLOWED_COMMANDS"])

    def resolve_path(self, value):
        """相対パスは設定ファイルのあるディレクトリを基準に解決する。空なら None"""
        if value in (None, "", False):
            return None
        if not isinstance(value, str):
            raise ConfigError("パスの指定は文字列である必要があります: %r" % (value,))
        value = os.path.expanduser(value)
        if not os.path.isabs(value):
            value = os.path.join(self.config_dir, value)
        return value

    def _parse_commands(self, raw):
        if not isinstance(raw, dict):
            raise ConfigError("ALLOWED_COMMANDS は {\"表示名\": コマンド} 形式のオブジェクトである必要があります")
        commands = {}
        for label, value in raw.items():
            if not isinstance(label, str) or not label.strip():
                raise ConfigError("ALLOWED_COMMANDS の表示名が空です")
            if isinstance(value, (str, list)):
                value = {"command": value}
            if not isinstance(value, dict):
                raise ConfigError("ALLOWED_COMMANDS[%r] の形式が不正です" % label)
            command = value.get("command")
            if isinstance(command, str):
                if not command.strip():
                    raise ConfigError("ALLOWED_COMMANDS[%r] のコマンドが空です" % label)
                default_shell = True
            elif isinstance(command, list) and command and all(isinstance(c, str) for c in command):
                default_shell = False
            else:
                raise ConfigError("ALLOWED_COMMANDS[%r].command は文字列か文字列の配列で指定してください" % label)
            shell = _as_bool(value.get("shell", default_shell), "ALLOWED_COMMANDS[%r].shell" % label)
            if shell and isinstance(command, list):
                raise ConfigError("ALLOWED_COMMANDS[%r]: 配列形式のコマンドでは shell は false にしてください" % label)
            if not shell and isinstance(command, str) and os.name != "nt":
                # Windows の CreateProcess は文字列をそのまま受け取れるため POSIX のみ分割する
                command = shlex.split(command)
            timeout = _as_int(value.get("timeout", self.command_timeout),
                              "ALLOWED_COMMANDS[%r].timeout" % label, 1)
            cwd = self.resolve_path(value.get("cwd"))
            description = _as_str(value.get("description", ""), "ALLOWED_COMMANDS[%r].description" % label)
            commands[label] = CommandSpec(label, command, shell, timeout, cwd, description)
        return commands


def _as_str(value, name):
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ConfigError("%s は文字列で指定してください" % name)
    return value


def _as_bool(value, name):
    if not isinstance(value, bool):
        raise ConfigError("%s は true / false で指定してください" % name)
    return value


def _as_int(value, name, minimum=None, maximum=None):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError("%s は整数で指定してください" % name)
    if minimum is not None and value < minimum:
        raise ConfigError("%s は %d 以上で指定してください" % (name, minimum))
    if maximum is not None and value > maximum:
        raise ConfigError("%s は %d 以下で指定してください" % (name, maximum))
    return value


def config_path_from_env():
    return os.environ.get("SAFEEXEC_CONFIG") or DEFAULT_CONFIG_FILE


def load_config(path=None):
    """設定ファイルを読み込んで Settings を返す。

    読み込みや検証に失敗した場合は ConfigError を送出する
    (以前のように既定パスワードへフォールバックすることはしない)。
    """
    path = path or config_path_from_env()
    if not os.path.exists(path):
        raise ConfigError(
            "設定ファイル %s が見つかりません。config.example.json をコピーして作成してください" % path
        )
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            raw = json.load(f)
    except (OSError, ValueError) as e:
        raise ConfigError("設定ファイル %s を読み込めません: %s" % (path, e))
    return Settings(raw, config_path=path)


# ======================================================================
# パスワード / セッション
# ======================================================================

def _b64e(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64d(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def hash_password(password, iterations=PBKDF2_ITERATIONS, salt=None):
    """PASSWORD_HASH に設定する文字列を生成する"""
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "%s$%d$%s$%s" % (PBKDF2_ALGORITHM, iterations, _b64e(salt), _b64e(digest))


def _parse_password_hash(encoded):
    try:
        algorithm, iterations, salt, digest = encoded.split("$")
        iterations = int(iterations)
        salt, digest = _b64d(salt), _b64d(digest)
    except (ValueError, TypeError):
        raise ConfigError("PASSWORD_HASH の書式が不正です (pbkdf2_sha256$反復回数$salt$hash)")
    if algorithm != PBKDF2_ALGORITHM or iterations < 1 or not salt or not digest:
        raise ConfigError("PASSWORD_HASH の書式が不正です (pbkdf2_sha256$反復回数$salt$hash)")
    return iterations, salt, digest


def verify_password(password, settings):
    if not isinstance(password, str) or not password:
        return False
    if settings.password_hash:
        iterations, salt, expected = _parse_password_hash(settings.password_hash)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(actual, expected)
    return hmac.compare_digest(password.encode("utf-8"), settings.password.encode("utf-8"))


def _sign(settings, message):
    return _b64e(hmac.new(settings.signing_key, message.encode("utf-8"), hashlib.sha256).digest())


def create_session_token(settings, now=None):
    expires = int(now if now is not None else time.time()) + settings.session_lifetime
    payload = "%d.%s" % (expires, secrets.token_urlsafe(18))
    return payload + "." + _sign(settings, "session:" + payload)


def parse_session_token(settings, token, now=None):
    """有効なトークンならセッション ID (nonce) を、無効なら None を返す"""
    if not token or not isinstance(token, str) or token.count(".") != 2:
        return None
    expires, nonce, signature = token.split(".")
    payload = expires + "." + nonce
    if not _safe_equals(signature, _sign(settings, "session:" + payload)):
        return None
    try:
        if int(expires) < (now if now is not None else time.time()):
            return None
    except ValueError:
        return None
    return nonce


def _safe_equals(a, b):
    """タイミング攻撃に強い文字列比較 (非 ASCII 文字が来ても例外にしない)"""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def csrf_token_for(settings, session_id):
    return _sign(settings, "csrf:" + session_id)


# ======================================================================
# ログイン試行回数の制限
# ======================================================================

class LoginThrottle:
    """IP アドレスごとのログイン失敗回数を記録し、一定回数を超えたらロックする。

    CGI ではリクエストごとにプロセスが起動するため、状態はファイルに保存する
    (ファイルに書けない場合はプロセス内メモリのみで動作する)。
    """

    _lock = threading.Lock()

    def __init__(self, settings):
        self.settings = settings
        self.path = settings.lockout_file
        self._memory = {}

    def _load(self):
        if self.path:
            try:
                with open(self.path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    return data
            except (OSError, ValueError):
                pass
        return dict(self._memory)

    def _save(self, data):
        self._memory = data
        if not self.path:
            return
        tmp = "%s.%d.tmp" % (self.path, os.getpid())
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f)
            os.replace(tmp, self.path)
        except OSError as e:
            get_logger().warning("Failed to write lockout file %s: %s", self.path, e)
            try:
                os.remove(tmp)
            except OSError:
                pass

    def _recent(self, data, ip, now):
        window = self.settings.login_lockout_seconds
        return [t for t in data.get(ip, []) if isinstance(t, (int, float)) and now - t < window]

    def is_locked(self, ip, now=None):
        if self.settings.login_max_attempts <= 0:
            return False
        now = now if now is not None else time.time()
        with self._lock:
            return len(self._recent(self._load(), ip, now)) >= self.settings.login_max_attempts

    def record_failure(self, ip, now=None):
        if self.settings.login_max_attempts <= 0:
            return
        now = now if now is not None else time.time()
        with self._lock:
            data = self._load()
            # 期限切れのエントリを掃除する
            data = {k: self._recent(data, k, now) for k in data}
            data = {k: v for k, v in data.items() if v}
            data.setdefault(ip, []).append(now)
            self._save(data)

    def reset(self, ip):
        with self._lock:
            data = self._load()
            if data.pop(ip, None) is not None:
                self._save(data)


# ======================================================================
# ロギング
# ======================================================================

_logger = logging.getLogger("SafeExec")


def get_logger():
    return _logger


def setup_logging(settings):
    """ログ出力先を設定する。ファイルに書けない場合は標準エラー出力へ"""
    for handler in list(_logger.handlers):
        if getattr(handler, "_safeexec", False):
            _logger.removeHandler(handler)
            handler.close()
    _logger.setLevel(logging.INFO)
    _logger.propagate = False
    formatter = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")
    handler = None
    error = None
    if settings is not None and settings.log_file:
        try:
            handler = logging.FileHandler(settings.log_file, encoding="utf-8")
        except OSError as e:
            error = e
    if handler is None:
        handler = logging.StreamHandler(sys.stderr)
    handler._safeexec = True
    handler.setFormatter(formatter)
    _logger.addHandler(handler)
    if error is not None:
        _logger.error("Failed to initialize file logging: %s", error)


def _clean(value, limit=200):
    """ログインジェクション対策: 改行などの制御文字をエスケープする"""
    text = "" if value is None else str(value)
    return repr(text[:limit])[1:-1]


# ======================================================================
# コマンド実行
# ======================================================================

class CommandResult:
    def __init__(self, output, returncode, duration, timed_out=False, truncated=False, error=None):
        self.output = output
        self.returncode = returncode
        self.duration = duration
        self.timed_out = timed_out
        self.truncated = truncated
        self.error = error


def decode_output(data, encoding=""):
    """コマンド出力をデコードする。

    UTF-8 として解釈できればそれを使い、だめならロケール本来のエンコーディング
    (Windows 日本語環境なら cp932) で置換付きデコードする。
    """
    if encoding:
        return data.decode(encoding, errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    if hasattr(locale, "getencoding"):  # Python 3.11+: UTF-8 モードの影響を受けない
        fallback = locale.getencoding()
    else:
        fallback = locale.getpreferredencoding(False)
    try:
        return data.decode(fallback, errors="replace")
    except LookupError:
        return data.decode("utf-8", errors="replace")


def _kill_process_tree(proc):
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        proc.kill()
    except OSError:
        pass


def run_command(spec, max_output_bytes, encoding=""):
    """許可済みコマンドを実行し、標準出力と標準エラー出力をまとめて返す"""
    started = time.monotonic()
    popen_kwargs = {}
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kwargs["start_new_session"] = True  # タイムアウト時に子孫プロセスごと停止するため
    try:
        proc = subprocess.Popen(
            spec.command,
            shell=spec.shell,
            cwd=spec.cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            **popen_kwargs
        )
    except (OSError, ValueError) as e:
        return CommandResult("", None, time.monotonic() - started, error=str(e))

    chunks = []
    state = {"size": 0, "truncated": False}

    def reader():
        # 上限を超えた分は読み捨てる (パイプが詰まって子プロセスが止まらないように)
        while True:
            block = proc.stdout.read(65536)
            if not block:
                break
            remaining = max_output_bytes - state["size"]
            if remaining > 0:
                chunks.append(block[:remaining])
                state["size"] += min(len(block), remaining)
            if len(block) > remaining:
                state["truncated"] = True

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()
    timed_out = False
    try:
        proc.wait(timeout=spec.timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_process_tree(proc)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
    thread.join(timeout=10)
    try:
        proc.stdout.close()
    except OSError:
        pass
    output = decode_output(b"".join(chunks), encoding)
    return CommandResult(output, proc.returncode, time.monotonic() - started,
                         timed_out=timed_out, truncated=state["truncated"])


def _probe(args, timeout=5):
    """環境情報の取得用。コマンドがなければ None を返す"""
    exe = shutil.which(args[0])
    if not exe:
        return None
    try:
        result = subprocess.run([exe] + list(args[1:]), stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "(タイムアウトしました)"
    except OSError as e:
        return "(実行できません: %s)" % e
    return decode_output(result.stdout).strip()


# ======================================================================
# 環境情報
# ======================================================================

def _format_bytes(num):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if num < 1024 or unit == "TB":
            return "%.1f %s" % (num, unit)
        num /= 1024.0


def _disk_info():
    if os.name != "nt":
        out = _probe(["df", "-h"])
        if out:
            return out
    lines = []
    if os.name == "nt":
        import string
        paths = ["%s:\\" % d for d in string.ascii_uppercase if os.path.exists("%s:\\" % d)]
    else:
        paths = ["/"]
    for path in paths:
        try:
            usage = shutil.disk_usage(path)
        except OSError:
            continue
        lines.append("%s  合計: %s  使用: %s  空き: %s" % (
            path, _format_bytes(usage.total), _format_bytes(usage.used), _format_bytes(usage.free)))
    return "\n".join(lines) or "取得できません"


def _memory_info():
    if os.name == "nt":
        try:
            import ctypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))
            return "合計: %s\n空き: %s\n使用率: %d%%" % (
                _format_bytes(stat.ullTotalPhys), _format_bytes(stat.ullAvailPhys), stat.dwMemoryLoad)
        except Exception:  # noqa: BLE001 - 取得できなくても画面は表示する
            return "取得できません"
    out = _probe(["free", "-h"])
    if out:
        return out
    try:
        with open("/proc/meminfo", "r") as f:
            return "".join(f.readlines()[:5]).strip()
    except OSError:
        return "取得できません"


def collect_envinfo(settings):
    demo = settings.demo_mode
    info = {}

    def lines(d):
        return "\n".join("%s: %s" % (k, v) for k, v in d.items())

    try:
        ip_address = socket.gethostbyname(socket.gethostname())
    except OSError:
        ip_address = "取得できません"

    try:
        user = getpass.getuser()
    except Exception:  # noqa: BLE001
        user = "取得できません"

    system_info = {
        "OS情報": lines({
            "名前": platform.system(),
            "バージョン": platform.version(),
            "リリース": platform.release(),
            "アーキテクチャ": platform.machine(),
            "プロセッサ": platform.processor(),
        }),
        "ユーザー情報": lines({
            "ユーザー名": "demo_user" if demo else user,
            "カレントディレクトリ": "/home/demo_user/app" if demo else os.getcwd(),
            "ホスト名": "demo-server" if demo else socket.gethostname(),
        }),
        "ネットワーク情報": lines({"IPアドレス": "192.168.1.100" if demo else ip_address}),
        "時間情報": lines({
            "現在時刻": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "タイムゾーン": str(datetime.datetime.now().astimezone().tzinfo),
        }),
        "ディスク情報": _disk_info(),
        "メモリ情報": _memory_info(),
    }
    if demo:
        system_info["デモモード通知"] = "※デモモード有効: ユーザー情報とネットワーク情報はダミーデータです。"
    info["システム情報"] = system_info

    probes = {
        "PHP": (["php", "--version"], "php", ["composer", "show"]),
        "Perl": (["perl", "-v"], "perl", ["cpanm", "--info", "--installed"]),
        "Ruby": (["ruby", "-v"], "ruby", ["gem", "list"]),
        "Node.js": (["node", "-v"], "node", ["npm", "list", "-g", "--depth=0"]),
    }
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        pip_future = pool.submit(_probe_python_packages)
        futures = {}
        for name, (version_cmd, exe, package_cmd) in probes.items():
            futures[name] = (pool.submit(_probe, version_cmd), pool.submit(_probe, package_cmd))
        info["Python"] = {
            "version": sys.version.split()[0],
            "executable": "/usr/bin/python3" if demo else sys.executable,
            "packages": pip_future.result() or "pip list の実行に失敗しました",
        }
        for name, (version_cmd, exe, package_cmd) in probes.items():
            version_future, package_future = futures[name]
            version = version_future.result()
            packages = package_future.result()
            info[name] = {
                "version": version or "%s は見つかりません" % name,
                "path": shutil.which(exe) or "N/A",
                "packages": packages or "パッケージ情報を取得できません (%s がインストールされていない可能性があります)"
                % package_cmd[0],
            }
    return info


def _probe_python_packages():
    try:
        result = subprocess.run([sys.executable, "-m", "pip", "list"], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)
        return decode_output(result.stdout).strip()
    except (OSError, subprocess.SubprocessError):
        return None


# ======================================================================
# テンプレート
# ======================================================================

jinja_env = jinja2.Environment(autoescape=True, trim_blocks=True, lstrip_blocks=True)

BASE_TEMPLATE = """<!DOCTYPE html>
<html lang="ja">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="robots" content="noindex, nofollow">
    <title>SafeExec - {{ title }}</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet"
          integrity="sha384-QWTKZyjpPEjISv5WaRU9OFeRpok6YctnYmDr5pNlyT2bRjXh0JMhjY6hW+ALEwIH" crossorigin="anonymous">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.min.css" rel="stylesheet"
          integrity="sha384-XGjxtQfXaH2tnPFa9x+ruJTuLE3Aa6LhHSWRr1XeTyhezb4abCG4ccI5AkVDxqC+" crossorigin="anonymous">
    <style>
        body { padding-top: 2rem; padding-bottom: 2rem; background-color: #f8f9fa; }
        .header { margin-bottom: 2rem; padding-bottom: 1rem; border-bottom: 1px solid #dee2e6; }
        .footer { margin-top: 3rem; padding-top: 1.5rem; border-top: 1px solid #dee2e6; color: #6c757d; text-align: center; }
        .nav-link { color: #495057; font-weight: 500; }
        .nav-link:hover { color: #0d6efd; }
        .card { border: none; box-shadow: 0 0.125rem 0.25rem rgba(0, 0, 0, 0.075); }
        pre { white-space: pre-wrap; word-break: break-all; max-height: 70vh; overflow-y: auto; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header d-flex flex-wrap justify-content-between align-items-center">
            <h1 class="h3 mb-0 text-primary"><i class="bi bi-shield-lock-fill me-2"></i>SafeExec</h1>
            {% if authenticated %}
            <nav class="nav align-items-center">
                <a class="nav-link" href="{{ base }}/"><i class="bi bi-terminal me-1"></i>コマンド実行</a>
                {% if enable_envinfo %}
                <a class="nav-link" href="{{ base }}/envinfo"><i class="bi bi-info-circle me-1"></i>環境情報</a>
                {% endif %}
                <form method="post" action="{{ base }}/logout" class="d-inline">
                    <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
                    <button type="submit" class="nav-link btn btn-link text-danger"><i class="bi bi-box-arrow-right me-1"></i>ログアウト</button>
                </form>
            </nav>
            {% endif %}
        </div>

        <main>
            <h2 class="h4 mb-4 text-secondary">{{ title }}</h2>
            {{ content|safe }}
        </main>

        <div class="footer">
            <p>SafeExec v{{ version }} &copy; {{ current_year }} 門王 (<a href="https://monou.jp" target="_blank" rel="noopener noreferrer" class="text-secondary">https://monou.jp</a>)
            | <a href="https://www.gnu.org/licenses/agpl-3.0.html" target="_blank" rel="noopener noreferrer" class="text-secondary text-decoration-none">GNU AGPLv3</a>
            | <a href="https://github.com/monou-jp/SafeExec-OSS" target="_blank" rel="noopener noreferrer" class="text-secondary text-decoration-none">Source</a></p>
        </div>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"
            integrity="sha384-YvpcrYf0tY3lHB60NNkmXc5s9fDVZLESaAA55NDzOxhy9GkcIdslK1eN7N6jIeHz" crossorigin="anonymous"></script>
    <script nonce="{{ csp_nonce }}">
    (function () {
        var form = document.getElementById('execForm');
        if (form) {
            form.addEventListener('submit', function () {
                document.getElementById('execBtn').disabled = true;
                document.getElementById('btnText').innerText = '実行中...';
                document.getElementById('btnSpinner').classList.remove('d-none');
            });
            var select = document.getElementById('command');
            var desc = document.getElementById('commandDescription');
            var update = function () {
                var opt = select.options[select.selectedIndex];
                desc.textContent = opt ? (opt.getAttribute('data-description') || '') : '';
            };
            select.addEventListener('change', update);
            update();
        }
        var copyBtn = document.getElementById('copyBtn');
        if (copyBtn) {
            copyBtn.addEventListener('click', function () {
                var content = document.getElementById('outputContent').innerText;
                navigator.clipboard.writeText(content).then(function () {
                    copyBtn.innerHTML = '<i class="bi bi-check2 me-1"></i>コピーしました';
                    setTimeout(function () { copyBtn.innerHTML = '<i class="bi bi-clipboard me-1"></i>コピー'; }, 2000);
                });
            });
        }
    })();
    </script>
</body>
</html>
"""

INDEX_TEMPLATE = """
{% if commands %}
<div class="card mb-4">
    <div class="card-body">
        <form method="post" action="{{ base }}/" class="mb-0" id="execForm">
            <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
            <div class="mb-3">
                <label for="command" class="form-label">実行するコマンドを選択:</label>
                <select name="command" id="command" class="form-select">
                    {% for spec in commands %}
                    <option value="{{ spec.label }}" data-description="{{ spec.description }}"{% if spec.label == selected %} selected{% endif %}>{{ spec.label }}</option>
                    {% endfor %}
                </select>
                <div class="form-text" id="commandDescription"></div>
            </div>
            <button type="submit" class="btn btn-primary" id="execBtn">
                <span id="btnText">実行</span>
                <span id="btnSpinner" class="spinner-border spinner-border-sm d-none" role="status" aria-hidden="true"></span>
            </button>
        </form>
    </div>
</div>
{% else %}
<div class="alert alert-warning">実行可能なコマンドが設定されていません。設定ファイルの <code>ALLOWED_COMMANDS</code> を確認してください。</div>
{% endif %}

{% if error %}
<div class="alert alert-danger"><i class="bi bi-exclamation-triangle-fill me-2"></i>{{ error }}</div>
{% endif %}

{% if result %}
<div class="card">
    <div class="card-header d-flex flex-wrap justify-content-between align-items-center gap-2">
        <h3 class="h5 card-title mb-0">実行結果: <code>{{ selected }}</code></h3>
        <div class="d-flex align-items-center gap-2">
            {% if result.timed_out %}
            <span class="badge text-bg-danger">タイムアウト</span>
            {% elif result.returncode == 0 %}
            <span class="badge text-bg-success">終了コード 0</span>
            {% elif result.returncode is not none %}
            <span class="badge text-bg-warning">終了コード {{ result.returncode }}</span>
            {% endif %}
            <span class="badge text-bg-light">{{ '%.2f'|format(result.duration) }} 秒</span>
            <button type="button" class="btn btn-sm btn-outline-secondary" id="copyBtn"><i class="bi bi-clipboard me-1"></i>コピー</button>
        </div>
    </div>
    <div class="card-body">
        {% if result.error %}
        <div class="alert alert-danger mb-3">コマンドを起動できませんでした: {{ result.error }}</div>
        {% endif %}
        {% if result.timed_out %}
        <div class="alert alert-danger mb-3">制限時間 ({{ timeout }} 秒) を超えたため強制終了しました。</div>
        {% endif %}
        {% if result.truncated %}
        <div class="alert alert-warning mb-3">出力が上限サイズを超えたため、途中で切り詰めています。</div>
        {% endif %}
        <pre class="bg-light p-3 rounded mb-0" id="outputContent">{% if result.output %}{{ result.output }}{% elif not result.error %}コマンドは実行されましたが、出力はありませんでした。{% endif %}</pre>
    </div>
</div>
{% endif %}
"""

ENVINFO_TEMPLATE = """
<div class="accordion" id="envAccordion">
    {% for section, details in info.items() %}
    <div class="accordion-item">
        <h2 class="accordion-header" id="heading{{ loop.index }}">
            <button class="accordion-button {% if not loop.first %}collapsed{% endif %}" type="button"
                    data-bs-toggle="collapse" data-bs-target="#collapse{{ loop.index }}"
                    aria-expanded="{% if loop.first %}true{% else %}false{% endif %}"
                    aria-controls="collapse{{ loop.index }}">
                {{ section }}
            </button>
        </h2>
        <div id="collapse{{ loop.index }}" class="accordion-collapse collapse {% if loop.first %}show{% endif %}"
             aria-labelledby="heading{{ loop.index }}" data-bs-parent="#envAccordion">
            <div class="accordion-body">
                {% for k, v in details.items() %}
                <div class="mb-3">
                    <h3 class="h6">{{ k }}</h3>
                    <pre class="bg-light p-2 rounded">{{ v }}</pre>
                </div>
                {% endfor %}
            </div>
        </div>
    </div>
    {% endfor %}
</div>
"""

LOGIN_TEMPLATE = """
<div class="row justify-content-center">
    <div class="col-md-6">
        <div class="card shadow-sm">
            <div class="card-header bg-primary text-white">
                <h3 class="h5 mb-0">ログイン</h3>
            </div>
            <div class="card-body">
                <form method="post" action="{{ base }}/login">
                    <div class="mb-3">
                        <label for="password" class="form-label">パスワード:</label>
                        <input type="password" class="form-control" id="password" name="password"
                               placeholder="パスワードを入力" autocomplete="current-password" required autofocus>
                    </div>
                    <div class="d-grid">
                        <button type="submit" class="btn btn-primary">ログイン</button>
                    </div>
                </form>
                {% if error %}
                <div class="alert alert-danger mt-3 mb-0">
                    <i class="bi bi-exclamation-triangle-fill me-2"></i>{{ error }}
                </div>
                {% endif %}
            </div>
        </div>
    </div>
</div>
"""

ERROR_TEMPLATE = """
<div class="alert alert-danger">
    <i class="bi bi-exclamation-octagon-fill me-2"></i>{{ message }}
</div>
"""


def render_template(template_str, **kwargs):
    return jinja_env.from_string(template_str).render(**kwargs)


# ======================================================================
# Web アプリケーション
# ======================================================================

app = Bottle()

_state = {"settings": None, "error": None, "throttle": None}


def configure(settings):
    """アプリケーションに設定を適用する (テストからも利用する)"""
    _state["settings"] = settings
    _state["error"] = None
    _state["throttle"] = LoginThrottle(settings)
    setup_logging(settings)
    for key in settings.unknown_keys:
        get_logger().warning("Unknown config key ignored: %s", key)


def init_app(config_path=None):
    """設定ファイルを読み込んでアプリケーションを初期化する。失敗してもアプリは起動し、エラーページを返す"""
    try:
        configure(load_config(config_path))
    except ConfigError as e:
        _state["settings"] = None
        _state["error"] = str(e)
        setup_logging(None)
        get_logger().error("Configuration error: %s", e)
    return _state["error"]


def current_settings():
    return _state["settings"]


def base_path():
    """CGI などでサブパスに配置された場合でも正しくリンクできるようにする"""
    return request.script_name.rstrip("/")


def client_ip(settings):
    if settings.trust_proxy_headers:
        forwarded = request.environ.get("HTTP_X_FORWARDED_FOR", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.environ.get("REMOTE_ADDR") or "unknown"


def is_https():
    if request.environ.get("wsgi.url_scheme") == "https" or request.environ.get("HTTPS", "").lower() in ("on", "1"):
        return True
    settings = current_settings()
    return bool(settings and settings.trust_proxy_headers
                and request.environ.get("HTTP_X_FORWARDED_PROTO", "").lower() == "https")


def current_session(settings):
    return parse_session_token(settings, request.get_cookie(SESSION_COOKIE))


def form_value(name):
    """フォーム値を UTF-8 文字列として取得する (日本語の値も正しく扱う)"""
    value = request.forms.getunicode(name)
    return value if value is not None else None


def check_csrf(settings, session_id):
    token = form_value("csrf_token") or ""
    return _safe_equals(token, csrf_token_for(settings, session_id))


def _new_nonce():
    nonce = secrets.token_urlsafe(16)
    request.environ["safeexec.csp_nonce"] = nonce
    return nonce


def render_page(title, content_template, session_id=None, status=200, **kwargs):
    settings = current_settings()
    base = base_path()
    nonce = request.environ.get("safeexec.csp_nonce") or _new_nonce()
    csrf = csrf_token_for(settings, session_id) if (settings and session_id) else ""
    content = render_template(content_template, base=base, csrf_token=csrf, **kwargs)
    response.status = status
    return render_template(
        BASE_TEMPLATE,
        title=title,
        content=content,
        authenticated=bool(session_id),
        enable_envinfo=bool(settings and settings.enable_envinfo),
        csrf_token=csrf,
        csp_nonce=nonce,
        base=base,
        version=__version__,
        current_year=datetime.datetime.now().year,
    )


def redirect_to(path):
    """アプリ内のパスへリダイレクトする (CGI などのサブパス配置にも対応)"""
    redirect(base_path() + path, 303)


@app.hook("before_request")
def _before_request():
    _new_nonce()


@app.hook("after_request")
def _security_headers():
    nonce = request.environ.get("safeexec.csp_nonce", "")
    response.set_header(
        "Content-Security-Policy",
        "default-src 'none'; "
        "script-src 'nonce-%s' https://cdn.jsdelivr.net; "
        "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "font-src https://cdn.jsdelivr.net; img-src 'self' data:; connect-src 'self'; "
        "form-action 'self'; frame-ancestors 'none'; base-uri 'none'" % nonce,
    )
    response.set_header("X-Frame-Options", "DENY")
    response.set_header("X-Content-Type-Options", "nosniff")
    response.set_header("Referrer-Policy", "no-referrer")
    response.set_header("Cache-Control", "no-store")
    if is_https():
        response.set_header("Strict-Transport-Security", "max-age=31536000")


def _require_settings():
    settings = current_settings()
    if settings is None:
        get_logger().error("Request rejected because of configuration error")
        body = render_page("設定エラー", ERROR_TEMPLATE, status=503,
                           message="SafeExec の設定に問題があるため利用できません。"
                                   "管理者はサーバーのログ、または `python index.py --check-config` で詳細を確認してください。")
        raise HTTPResponse(body, status=503, headers=dict(response.headerlist))
    return settings


def _require_login():
    settings = _require_settings()
    session_id = current_session(settings)
    if not session_id:
        redirect_to("/login")
    return settings, session_id


@app.route("/", method=["GET", "POST"])
def index():
    settings, session_id = _require_login()
    log = get_logger()
    result = None
    error = None
    selected = None
    timeout = None

    if request.method == "POST":
        ip = client_ip(settings)
        if not check_csrf(settings, session_id):
            log.warning("CSRF token mismatch on command execution (IP: %s)", _clean(ip))
            error = "フォームの有効期限が切れたか、不正なリクエストです。ページを再読み込みしてください。"
            response.status = 400
        else:
            selected = form_value("command")
            spec = settings.commands.get(selected) if selected is not None else None
            if spec is None:
                log.warning("Unauthorized command attempted: %s (IP: %s)", _clean(selected), _clean(ip))
                error = "許可されていないコマンドです。"
                response.status = 400
                selected = None
            else:
                timeout = spec.timeout
                log.info("Command execution requested: %s (IP: %s)", _clean(selected), _clean(ip))
                result = run_command(spec, settings.max_output_bytes, settings.output_encoding)
                if result.error:
                    log.error("Command failed to start: %s, Error: %s", _clean(selected), _clean(result.error))
                elif result.timed_out:
                    log.warning("Command timed out after %ss: %s", spec.timeout, _clean(selected))
                else:
                    log.info("Command finished: %s (exit code %s, %.2fs)",
                             _clean(selected), result.returncode, result.duration)

    status = response.status_code
    return render_page(
        "コマンド実行",
        INDEX_TEMPLATE,
        session_id=session_id,
        status=status,
        commands=list(settings.commands.values()),
        selected=selected,
        result=result,
        error=error,
        timeout=timeout,
    )


@app.route("/api/version")
def api_version():
    return {"version": __version__, "system": "SafeExec-OSS", "status": "OK"}


@app.route("/envinfo")
def envinfo():
    settings, session_id = _require_login()
    if not settings.enable_envinfo:
        return render_page("環境情報", ERROR_TEMPLATE, session_id=session_id, status=404,
                           message="環境情報ページは無効化されています。")
    return render_page("環境情報", ENVINFO_TEMPLATE, session_id=session_id, info=collect_envinfo(settings))


@app.route("/login", method=["GET", "POST"])
def login():
    settings = _require_settings()
    if request.method == "GET" and current_session(settings):
        redirect_to("/")

    error = None
    if request.method == "POST":
        ip = client_ip(settings)
        throttle = _state["throttle"]
        if throttle.is_locked(ip):
            get_logger().warning("Login rejected because of too many failures (IP: %s)", _clean(ip))
            error = "ログイン失敗が続いたため、一時的にログインを制限しています。しばらく待ってから再度お試しください。"
            response.status = 429
        elif verify_password(form_value("password"), settings):
            throttle.reset(ip)
            response.set_cookie(
                SESSION_COOKIE,
                create_session_token(settings),
                path=base_path() or "/",
                max_age=settings.session_lifetime,
                httponly=True,
                samesite="strict",
                secure=is_https() if settings.cookie_secure == "auto" else settings.cookie_secure,
            )
            get_logger().info("Successful login (IP: %s)", _clean(ip))
            redirect_to("/")
        else:
            throttle.record_failure(ip)
            get_logger().warning("Failed login attempt (IP: %s)", _clean(ip))
            time.sleep(0.5)  # 総当たり攻撃の速度を落とす
            error = "パスワードが違います"
            response.status = 401

    return render_page("ログイン", LOGIN_TEMPLATE, status=response.status_code, error=error)


@app.route("/logout", method=["GET", "POST"])
def logout():
    settings = _require_settings()
    session_id = current_session(settings)
    if request.method == "GET":
        # GET でのログアウトは CSRF の踏み台になるため、ログイン済みならトップへ戻す
        redirect_to("/" if session_id else "/login")
    if session_id and not check_csrf(settings, session_id):
        redirect_to("/")
    response.delete_cookie(SESSION_COOKIE, path=base_path() or "/")
    get_logger().info("Logout (IP: %s)", _clean(client_ip(settings)))
    redirect_to("/login")


# WSGI サーバー (gunicorn / mod_wsgi など) から利用するためのエントリポイント
application = app


# ======================================================================
# 起動
# ======================================================================

def serve(settings, host=None, port=None):
    """スタンドアロンで起動する (マルチスレッド対応の wsgiref サーバー)"""
    from socketserver import ThreadingMixIn
    from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

    class ThreadingWSGIServer(ThreadingMixIn, WSGIServer):
        daemon_threads = True

    class QuietHandler(WSGIRequestHandler):
        def log_message(self, fmt, *args):
            if settings.debug:
                super().log_message(fmt, *args)

    host = host or settings.host
    port = port or settings.port
    bottle.debug(settings.debug)
    httpd = make_server(host, port, app, server_class=ThreadingWSGIServer, handler_class=QuietHandler)
    url_host = "[%s]" % host if ":" in host else host
    print("SafeExec v%s を起動しました: http://%s:%d/ (Ctrl+C で終了)" % (__version__, url_host, port))
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("警告: %s で待ち受けています。インターネットに公開する場合は必ず HTTPS のリバースプロキシを前段に置いてください。"
              % host, file=sys.stderr)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


def run_cgi():
    from wsgiref.handlers import CGIHandler
    CGIHandler().run(app)


def _prompt_password():
    first = getpass.getpass("新しいパスワード: ")
    if len(first) < 8:
        raise SystemExit("パスワードは 8 文字以上にしてください")
    if getpass.getpass("確認のためもう一度入力: ") != first:
        raise SystemExit("パスワードが一致しません")
    return first


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="index.py",
        description="SafeExec - 許可したコマンドだけを Web ブラウザから実行するツール",
    )
    parser.add_argument("-c", "--config", help="設定ファイルのパス (既定: index.py と同じ場所の config.json、"
                                               "または環境変数 SAFEEXEC_CONFIG)")
    parser.add_argument("--host", help="待ち受けアドレス (設定ファイルの HOST より優先)")
    parser.add_argument("--port", type=int, help="待ち受けポート (設定ファイルの PORT より優先)")
    parser.add_argument("--cgi", action="store_true", help="CGI として 1 リクエストを処理する")
    parser.add_argument("--hash-password", action="store_true",
                        help="PASSWORD_HASH に設定する値を生成して表示する")
    parser.add_argument("--check-config", action="store_true", help="設定ファイルを検証して終了する")
    parser.add_argument("--version", action="version", version="SafeExec %s" % __version__)
    args = parser.parse_args(argv)

    if args.hash_password:
        print(hash_password(_prompt_password()))
        return 0

    config_path = args.config or config_path_from_env()

    if args.check_config:
        try:
            settings = load_config(config_path)
        except ConfigError as e:
            print("NG: %s" % e, file=sys.stderr)
            return 1
        print("OK: %s" % config_path)
        print("  認証方式      : %s" % ("PASSWORD_HASH" if settings.password_hash else "PASSWORD (平文・非推奨)"))
        print("  許可コマンド  : %d 件" % len(settings.commands))
        for spec in settings.commands.values():
            print("    - %s => %s (shell=%s, timeout=%ss)" % (spec.label, spec.display, spec.shell, spec.timeout))
        print("  ログファイル  : %s" % (settings.log_file or "(標準エラー出力)"))
        for key in settings.unknown_keys:
            print("  警告: 不明な設定キー %s は無視されます" % key)
        if settings.password and not settings.password_hash:
            print("  警告: 平文パスワードは非推奨です。--hash-password で PASSWORD_HASH を生成してください")
        return 0

    init_app(config_path)
    settings = current_settings()

    if args.cgi or os.environ.get("GATEWAY_INTERFACE", "").startswith("CGI") or (settings and settings.cgi_mode):
        run_cgi()
        return 0

    if settings is None:
        print("設定エラー: %s" % _state["error"], file=sys.stderr)
        return 1
    serve(settings, args.host, args.port)
    return 0


if __name__ == "__main__":
    sys.exit(main())
else:
    # WSGI サーバーやテストから import された場合
    init_app()
