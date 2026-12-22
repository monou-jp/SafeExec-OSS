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

__version__ = "1.3.1"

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
    # 公開デモ用: ログイン画面に表示するパスワード (DEMO_MODE が有効なときだけ設定できる)
    "DEMO_PASSWORD": "",
    "DEBUG": False,
}


class ConfigError(Exception):
    """設定ファイルの不備を表す例外"""


# ======================================================================
# 設定
# ======================================================================

class CommandSpec:
    """実行を許可された 1 つのコマンド定義"""

    def __init__(self, label, command, shell, timeout, cwd, description, group="", confirm=""):
        self.label = label
        self.command = command
        self.shell = shell
        self.timeout = timeout
        self.cwd = cwd
        self.description = description
        self.group = group
        # 実行前に表示する確認メッセージ (空なら確認しない)
        self.confirm = confirm

    @property
    def display(self):
        """画面に表示するコマンドライン"""
        if isinstance(self.command, list):
            if os.name == "nt":
                return subprocess.list2cmdline(self.command)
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
        self.demo_password = _as_str(cfg["DEMO_PASSWORD"], "DEMO_PASSWORD")
        if self.demo_password:
            if not self.demo_mode:
                raise ConfigError("DEMO_PASSWORD は DEMO_MODE が有効なときだけ設定できます (ログイン画面にパスワードが表示されるため)")
            if not verify_password(self.demo_password, self):
                raise ConfigError("DEMO_PASSWORD がログイン用のパスワード (PASSWORD_HASH / PASSWORD) と一致しません")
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
            group = _as_str(value.get("group", ""), "ALLOWED_COMMANDS[%r].group" % label).strip()
            confirm = value.get("confirm", False)
            if confirm is True:
                confirm = "「%s」を実行します。よろしいですか？" % label
            elif confirm is False or confirm is None:
                confirm = ""
            elif not isinstance(confirm, str):
                raise ConfigError("ALLOWED_COMMANDS[%r].confirm は true / false か確認メッセージの文字列で指定してください"
                                  % label)
            commands[label] = CommandSpec(label, command, shell, timeout, cwd, description, group, confirm)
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
    """コマンド出力をデコードし、改行コードを LF に揃える"""
    return _decode_bytes(data, encoding).replace("\r\n", "\n")


def _decode_bytes(data, encoding=""):
    """UTF-8 として解釈できればそれを使い、だめならロケール本来のエンコーディング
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


def _first_line(text):
    for line in (text or "").splitlines():
        if line.strip():
            return line.strip()
    return ""


def collect_envinfo(settings):
    """環境情報ページに表示する情報を集める"""
    demo = settings.demo_mode

    try:
        ip_address = socket.gethostbyname(socket.gethostname())
    except OSError:
        ip_address = "取得できません"
    try:
        user = getpass.getuser()
    except Exception:  # noqa: BLE001
        user = "取得できません"

    now = datetime.datetime.now().astimezone()
    os_name = "%s %s" % (platform.system(), platform.release())
    system = [
        # (項目名, 値, 等幅フォントで表示するか)
        ("OS", os_name.strip(), False),
        ("OS バージョン", platform.version(), False),
        ("アーキテクチャ", platform.machine() or "-", False),
        ("ホスト名", "demo-server" if demo else socket.gethostname(), False),
        ("IP アドレス", "192.168.1.100" if demo else ip_address, True),
        ("実行ユーザー", "demo_user" if demo else user, False),
        ("作業ディレクトリ", "/home/demo_user/app" if demo else os.getcwd(), True),
        ("現在時刻", "%s (%s)" % (now.strftime("%Y-%m-%d %H:%M:%S"), now.tzname() or ""), False),
    ]

    probes = [
        ("PHP", ["php", "--version"], "php", ["composer", "show"]),
        ("Perl", ["perl", "-v"], "perl", ["cpanm", "--info", "--installed"]),
        ("Ruby", ["ruby", "-v"], "ruby", ["gem", "list"]),
        ("Node.js", ["node", "-v"], "node", ["npm", "list", "-g", "--depth=0"]),
    ]
    runtimes = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        disk_future = pool.submit(_disk_info)
        memory_future = pool.submit(_memory_info)
        pip_future = pool.submit(_probe_python_packages)
        futures = [(name, exe, package_cmd, pool.submit(_probe, version_cmd), pool.submit(_probe, package_cmd))
                   for name, version_cmd, exe, package_cmd in probes]

        runtimes.append({
            "name": "Python",
            "installed": True,
            "version": "Python " + sys.version.split()[0],
            "path": "/usr/bin/python3" if demo else sys.executable,
            "packages": pip_future.result(),
            "package_tool": "pip",
        })
        for name, exe, package_cmd, version_future, package_future in futures:
            version = version_future.result()
            path = shutil.which(exe)
            runtimes.append({
                "name": name,
                "installed": bool(path),
                "version": _first_line(version),
                "path": path or "",
                "packages": package_future.result() if path else None,
                "package_tool": package_cmd[0],
            })
        disk = disk_future.result()
        memory = memory_future.result()

    return {"system": system, "disk": disk, "memory": memory, "runtimes": runtimes, "demo": demo}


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
# 画面は外部の CSS / JavaScript / フォントに依存しない (インターネットに出られない
# サーバーでも表示が崩れず、CSP で外部ドメインを一切許可しなくて済む)。

jinja_env = jinja2.Environment(autoescape=True, trim_blocks=True, lstrip_blocks=True)

STYLE = """
:root {
  --bg: #f4f5f7; --surface: #ffffff; --surface-2: #f1f3f6; --border: #e1e4ea;
  --text: #1b2130; --muted: #5d6878; --accent: #2457d6; --accent-hover: #1b46b5;
  --accent-soft: #e8eefc; --on-accent: #ffffff;
  --success: #12804a; --success-soft: #e2f4e9; --warning: #9a5800; --warning-soft: #fff2d9;
  --danger: #c22b2b; --danger-soft: #fdeaea; --running: #2457d6; --running-soft: #e8eefc;
  --term-bg: #10141b; --term-text: #e4e7ec; --term-muted: #8a93a3;
  --radius: 12px; --shadow: 0 1px 2px rgba(16, 24, 40, .05), 0 1px 3px rgba(16, 24, 40, .07);
  --sans: system-ui, -apple-system, "Segoe UI", "Hiragino Sans", "Hiragino Kaku Gothic ProN", "BIZ UDPGothic", Meiryo, sans-serif;
  --mono: ui-monospace, SFMono-Regular, "Cascadia Mono", Menlo, Consolas, "BIZ UDGothic", monospace;
  color-scheme: light dark;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0e1116; --surface: #161a21; --surface-2: #1d222b; --border: #2a303b;
    --text: #e5e8ed; --muted: #98a2b1; --accent: #7aa2ff; --accent-hover: #9ab8ff;
    --accent-soft: #1c2742; --on-accent: #0b1020;
    --success: #4fc88e; --success-soft: #12301f; --warning: #f0b45a; --warning-soft: #33270f;
    --danger: #ff8080; --danger-soft: #3a1919; --running: #7aa2ff; --running-soft: #1c2742;
    --term-bg: #0a0c10; --shadow: none;
  }
}
*, *::before, *::after { box-sizing: border-box; }
[hidden] { display: none !important; }
html { -webkit-text-size-adjust: 100%; }
body { margin: 0; background: var(--bg); color: var(--text); font-family: var(--sans); font-size: 15px; line-height: 1.6; }
a { color: var(--accent); }
a:hover { color: var(--accent-hover); }
code, pre { font-family: var(--mono); }
h1, h2, h3 { line-height: 1.3; }
:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.icon { width: 18px; height: 18px; flex: none; }
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
.muted { color: var(--muted); }

/* ヘッダー */
.topbar { position: sticky; top: 0; z-index: 20; background: var(--surface); border-bottom: 1px solid var(--border); }
.topbar-inner { max-width: 1240px; margin: 0 auto; height: 56px; padding: 0 20px; display: flex; align-items: center; gap: 24px; }
.brand { display: flex; align-items: center; gap: 8px; font-weight: 700; font-size: 17px; color: var(--text); text-decoration: none; }
.brand .icon { color: var(--accent); width: 22px; height: 22px; }
.brand:hover { color: var(--text); }
.tabs { display: flex; gap: 4px; }
.tabs a { display: flex; align-items: center; gap: 6px; padding: 7px 12px; border-radius: 8px; color: var(--muted); font-weight: 600; font-size: 14px; text-decoration: none; }
.tabs a:hover { color: var(--text); background: var(--surface-2); }
.tabs a[aria-current="page"] { color: var(--accent); background: var(--accent-soft); }
.topbar .logout { margin-left: auto; }

/* レイアウト */
.container { max-width: 1240px; margin: 0 auto; padding: 28px 20px 8px; }
.page-head { margin-bottom: 20px; }
.page-head h1 { font-size: 22px; margin: 0 0 4px; }
.page-head p { margin: 0; color: var(--muted); }
.layout { display: grid; grid-template-columns: minmax(0, 5fr) minmax(0, 7fr); gap: 20px; align-items: start; }
.panel { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); box-shadow: var(--shadow); }
.panel-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 14px 18px; border-bottom: 1px solid var(--border); }
.panel-head h2 { font-size: 15px; margin: 0; display: flex; align-items: center; gap: 8px; }
.panel-body { padding: 18px; }
.results-panel { position: sticky; top: 76px; max-height: calc(100vh - 96px); display: flex; flex-direction: column; }
.results-panel .panel-body { overflow-y: auto; }
.count { font-size: 12px; font-weight: 600; color: var(--muted); background: var(--surface-2); border-radius: 999px; padding: 1px 8px; }
.grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 20px; margin-bottom: 20px; }
.section-title { font-size: 16px; margin: 28px 0 12px; }
.stack { display: flex; flex-direction: column; gap: 20px; min-width: 0; }
.kv code { font-size: 13.5px; }

/* ボタン・入力 */
.btn { display: inline-flex; align-items: center; justify-content: center; gap: 6px; height: 36px; padding: 0 14px; border-radius: 8px; border: 1px solid transparent; font: inherit; font-size: 14px; font-weight: 600; cursor: pointer; white-space: nowrap; text-decoration: none; transition: background-color .15s, border-color .15s; }
.btn .icon { width: 16px; height: 16px; }
.btn-primary { background: var(--accent); color: var(--on-accent); }
.btn-primary:hover { background: var(--accent-hover); color: var(--on-accent); }
.btn-ghost { background: transparent; color: var(--text); border-color: var(--border); }
.btn-ghost:hover { background: var(--surface-2); color: var(--text); }
.btn-plain { background: transparent; color: var(--muted); }
.btn-plain:hover { color: var(--text); background: var(--surface-2); }
.btn-sm { height: 30px; padding: 0 10px; font-size: 13px; }
.btn-block { width: 100%; height: 44px; font-size: 15px; }
.btn:disabled { opacity: .65; cursor: progress; }
.input { width: 100%; height: 42px; padding: 0 12px; border: 1px solid var(--border); border-radius: 8px; background: var(--surface); color: var(--text); font: inherit; }
.input:focus { outline: none; border-color: var(--accent); box-shadow: 0 0 0 3px var(--accent-soft); }
.search { position: relative; padding: 12px 18px; border-bottom: 1px solid var(--border); }
.search .icon { position: absolute; left: 30px; top: 50%; transform: translateY(-50%); color: var(--muted); width: 16px; height: 16px; }
.search .input { height: 38px; padding-left: 36px; }
kbd { font-family: var(--mono); font-size: 12px; border: 1px solid var(--border); border-bottom-width: 2px; border-radius: 4px; padding: 0 5px; color: var(--muted); }

/* バッジ・通知 */
.badge { display: inline-flex; align-items: center; gap: 5px; font-size: 12px; font-weight: 700; line-height: 1; padding: 5px 9px; border-radius: 999px; white-space: nowrap; }
.badge-success { color: var(--success); background: var(--success-soft); }
.badge-warning { color: var(--warning); background: var(--warning-soft); }
.badge-danger { color: var(--danger); background: var(--danger-soft); }
.badge-running { color: var(--running); background: var(--running-soft); }
.badge-neutral { color: var(--muted); background: var(--surface-2); }
.alert { display: flex; gap: 10px; align-items: flex-start; padding: 12px 14px; border-radius: 10px; border: 1px solid; margin: 0 0 16px; font-size: 14px; }
.alert .icon { margin-top: 2px; }
.alert-danger { color: var(--danger); background: var(--danger-soft); border-color: transparent; }
.alert-warning { color: var(--warning); background: var(--warning-soft); border-color: transparent; }
.alert-info { color: var(--accent); background: var(--accent-soft); border-color: transparent; }
.spinner { display: inline-block; width: 12px; height: 12px; border: 2px solid currentColor; border-right-color: transparent; border-radius: 50%; animation: spin .7s linear infinite; }
@keyframes spin { to { transform: rotate(360deg); } }
@media (prefers-reduced-motion: reduce) { .spinner { animation-duration: 2s; } }

/* コマンド一覧 */
.group-title { font-size: 12px; font-weight: 700; letter-spacing: .04em; color: var(--muted); margin: 0; padding: 14px 18px 2px; }
.cmd-list { list-style: none; margin: 0; padding: 0; }
.cmd + .cmd { border-top: 1px solid var(--border); }
.cmd-form { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: 14px; align-items: center; padding: 14px 18px; margin: 0; }
.cmd-title { font-weight: 700; display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.cmd-desc { margin: 2px 0 0; font-size: 13.5px; color: var(--muted); }
.cmd-line { display: block; margin-top: 6px; font-size: 12.5px; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.cmd-line::before { content: "$ "; opacity: .6; }
.btn-run .spinner { display: none; }
.btn-run.is-busy .spinner { display: inline-block; }
.btn-run.is-busy .icon { display: none; }
.no-match { padding: 18px; margin: 0; }

/* 実行結果 */
.empty { text-align: center; color: var(--muted); padding: 48px 16px; }
.empty .icon { width: 36px; height: 36px; opacity: .6; }
.empty p { margin: 8px 0 0; }
.result { --state: var(--running); border: 1px solid var(--border); border-left: 4px solid var(--state); border-radius: 10px; padding: 14px 16px; background: var(--surface); }
.result + .result { margin-top: 14px; }
.result[data-state="success"] { --state: var(--success); }
.result[data-state="warning"] { --state: var(--warning); }
.result[data-state="danger"] { --state: var(--danger); }
.result-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
.result-title { display: flex; align-items: center; gap: 10px; min-width: 0; }
.result-title strong { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.result-meta { display: flex; flex-wrap: wrap; gap: 4px 0; font-size: 13px; color: var(--muted); margin: 6px 0 10px; }
.result-meta span:empty { display: none; }
.result-meta span:not(:empty) ~ span:not(:empty)::before { content: "・"; margin: 0 4px; }
.note { margin: 0 0 10px; font-size: 13.5px; padding: 8px 12px; border-radius: 8px; background: var(--warning-soft); color: var(--warning); }
.result[data-state="danger"] .note { background: var(--danger-soft); color: var(--danger); }
.terminal { margin: 0; background: var(--term-bg); color: var(--term-text); font-size: 13px; line-height: 1.55; padding: 14px 16px; border-radius: 8px; white-space: pre-wrap; word-break: break-word; max-height: 60vh; overflow: auto; }
.terminal.is-empty { color: var(--term-muted); font-style: italic; }
.result:not([data-server-result]) .terminal:empty { display: none; }

/* 環境情報 */
.kv { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 10px 20px; margin: 0; }
.kv dt { color: var(--muted); font-size: 14px; }
.kv dd { margin: 0; word-break: break-all; }
.runtime { padding: 14px 18px; }
.runtime + .runtime { border-top: 1px solid var(--border); }
.runtime-head { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; }
.runtime-head h3 { font-size: 15px; margin: 0; min-width: 72px; }
.runtime-path { font-size: 12.5px; color: var(--muted); word-break: break-all; margin-top: 2px; }
details summary { cursor: pointer; color: var(--accent); font-size: 13.5px; font-weight: 600; margin-top: 8px; width: max-content; }
details[open] summary { margin-bottom: 8px; }
details .terminal { max-height: 360px; }

/* ログイン */
.auth { min-height: 100vh; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 24px 16px; }
.auth-card { width: 100%; max-width: 400px; padding: 32px 28px; }
.auth-logo { width: 48px; height: 48px; border-radius: 12px; display: grid; place-items: center; background: var(--accent-soft); color: var(--accent); margin-bottom: 16px; }
.auth-logo .icon { width: 26px; height: 26px; }
.auth h1 { font-size: 21px; margin: 0 0 4px; }
.auth-lead { margin: 0 0 24px; color: var(--muted); font-size: 14px; }
.field { margin-bottom: 18px; }
.field label { display: block; font-weight: 600; font-size: 14px; margin-bottom: 6px; }
.password { position: relative; }
.password .input { padding-right: 46px; }
.password .toggle { position: absolute; right: 4px; top: 4px; height: 34px; width: 38px; padding: 0; }
.auth .footer { margin-top: 24px; }
.demo-credential { display: flex; align-items: center; justify-content: space-between; gap: 12px; padding: 12px 14px; margin: -8px 0 20px; border: 1px dashed var(--border); border-radius: 10px; background: var(--accent-soft); }
.demo-credential-label { font-size: 12px; color: var(--muted); margin-bottom: 2px; }
.demo-credential code { font-family: var(--mono); font-size: 15px; word-break: break-all; }

/* 確認ダイアログ */
dialog.confirm { border: 0; border-radius: 14px; padding: 0; width: min(440px, calc(100% - 32px)); background: var(--surface); color: var(--text); box-shadow: 0 20px 50px rgba(0, 0, 0, .3); }
dialog.confirm::backdrop { background: rgba(10, 14, 20, .5); }
dialog.confirm form { padding: 22px; margin: 0; }
.confirm-title { display: flex; align-items: center; gap: 10px; font-size: 17px; margin: 0 0 10px; }
.confirm-title .icon { color: var(--warning); width: 22px; height: 22px; }
.confirm-message { margin: 0 0 12px; }
.confirm-command { display: block; font-size: 12.5px; background: var(--surface-2); padding: 8px 10px; border-radius: 6px; word-break: break-all; color: var(--muted); }
.confirm-actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 20px; }

.footer { text-align: center; font-size: 13px; color: var(--muted); padding: 24px 20px 32px; }
.footer a { color: var(--muted); }

@media (max-width: 960px) {
  .layout { grid-template-columns: minmax(0, 1fr); }
  .results-panel { position: static; max-height: none; }
}
@media (max-width: 560px) {
  .topbar-inner { gap: 10px; padding: 0 12px; }
  .brand span, .tabs .label-long, .topbar .logout span { display: none; }
  .tabs a { padding: 7px 10px; }
  .container { padding: 20px 12px 8px; }
  .cmd-form { padding: 14px; }
  .kv { grid-template-columns: minmax(0, 1fr); gap: 2px; }
  .kv dd { margin-bottom: 10px; }
}
"""

ICONS = """<svg xmlns="http://www.w3.org/2000/svg" hidden>
<defs>
<symbol id="i-shield" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/></symbol>
<symbol id="i-terminal" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></symbol>
<symbol id="i-server" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="8" rx="2"/><rect x="2" y="13" width="20" height="8" rx="2"/><line x1="6" y1="7" x2="6.01" y2="7"/><line x1="6" y1="17" x2="6.01" y2="17"/></symbol>
<symbol id="i-logout" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></symbol>
<symbol id="i-play" viewBox="0 0 24 24" fill="currentColor"><path d="M7 4.5v15a1 1 0 0 0 1.5.86l12.5-7.5a1 1 0 0 0 0-1.72L8.5 3.64A1 1 0 0 0 7 4.5z"/></symbol>
<symbol id="i-copy" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></symbol>
<symbol id="i-alert" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></symbol>
<symbol id="i-info" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></symbol>
<symbol id="i-search" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></symbol>
<symbol id="i-eye" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></symbol>
<symbol id="i-trash" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/><path d="M10 11v6M14 11v6"/></symbol>
</defs>
</svg>"""

FAVICON = ("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' "
           "stroke='%232457d6' stroke-width='2.2' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath "
           "d='M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z'/%3E%3Cpolyline points='9 12 11 14 15 10'/%3E%3C/svg%3E")

MACROS = """
{% macro icon(name) %}<svg class="icon" aria-hidden="true" focusable="false"><use href="#i-{{ name }}"/></svg>{% endmacro %}
{% macro result_card(r=None) %}
<article class="result" data-state="{{ r.state if r else 'running' }}"{% if r %} data-server-result{% endif %}>
  <div class="result-head">
    <div class="result-title">
      <span class="badge r-status badge-{{ r.state if r else 'running' }}">{% if r %}{{ r.status }}{% else %}<span class="spinner" aria-hidden="true"></span>実行中{% endif %}</span>
      <strong class="r-label">{{ r.label if r else '' }}</strong>
    </div>
    <button type="button" class="btn btn-plain btn-sm r-copy"{% if not (r and r.output) %} hidden{% endif %}>{{ icon('copy') }}<span>コピー</span></button>
  </div>
  <div class="result-meta"><span class="r-exit">{{ r.exit_text if r else '' }}</span><span class="r-duration">{{ r.duration if r else '' }}</span><span class="r-time">{{ ('完了 ' ~ r.finished_at) if r else '' }}</span></div>
  <div class="r-notes">{% if r %}{% for note in r.notes %}<p class="note">{{ note }}</p>{% endfor %}{% endif %}</div>
  <pre class="terminal r-output{% if r and not r.output %} is-empty{% endif %}">{% if r %}{{ r.output or '（出力はありません）' }}{% endif %}</pre>
</article>
{% endmacro %}
"""

SCRIPT = """
(function () {
  'use strict';

  // ---- ログイン画面: パスワードの表示切り替え ----
  var toggle = document.getElementById('toggle-password');
  if (toggle) {
    toggle.addEventListener('click', function () {
      var input = document.getElementById('password');
      var show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      toggle.setAttribute('aria-pressed', show ? 'true' : 'false');
      toggle.setAttribute('aria-label', show ? 'パスワードを隠す' : 'パスワードを表示');
      input.focus();
    });
  }

  // ---- ログイン画面 (デモモード): デモ用パスワードを入力欄に入れる ----
  var fillDemo = document.getElementById('fill-demo-password');
  if (fillDemo) {
    fillDemo.hidden = false;
    fillDemo.addEventListener('click', function () {
      var input = document.getElementById('password');
      input.value = document.getElementById('demo-password').textContent;
      input.focus();
    });
  }

  var results = document.getElementById('results');
  if (!results) { return; }
  var apiUrl = results.getAttribute('data-api');
  var empty = document.getElementById('results-empty');
  var clearBtn = document.getElementById('clear-results');
  var template = document.getElementById('result-template');
  var dialog = document.getElementById('confirm-dialog');
  var MAX_RESULTS = 20;
  var pendingForm = null;

  function refreshEmpty() {
    var has = results.children.length > 0;
    empty.hidden = has;
    clearBtn.hidden = !has;
  }

  function fill(card, v) {
    card.setAttribute('data-state', v.state);
    var status = card.querySelector('.r-status');
    status.className = 'badge r-status badge-' + v.state;
    status.textContent = v.status;
    card.querySelector('.r-label').textContent = v.label || '';
    card.querySelector('.r-exit').textContent = v.exit_text || '';
    card.querySelector('.r-duration').textContent = v.duration || '';
    card.querySelector('.r-time').textContent = v.finished_at ? '完了 ' + v.finished_at : '';
    var notes = card.querySelector('.r-notes');
    notes.textContent = '';
    (v.notes || []).forEach(function (text) {
      var p = document.createElement('p');
      p.className = 'note';
      p.textContent = text;
      notes.appendChild(p);
    });
    var out = card.querySelector('.r-output');
    if (v.state === 'error-only') {
      out.textContent = '';
    } else {
      out.textContent = v.output || '（出力はありません）';
      out.classList.toggle('is-empty', !v.output);
    }
    card.querySelector('.r-copy').hidden = !v.output;
  }

  function failCard(card, label, message, link) {
    fill(card, { state: 'danger', status: 'エラー', label: label, notes: [message] });
    card.querySelector('.r-output').textContent = '';
    card.querySelector('.r-output').classList.remove('is-empty');
    if (link) {
      var a = document.createElement('a');
      a.href = link;
      a.textContent = 'ログイン画面へ';
      a.className = 'btn btn-primary btn-sm';
      card.querySelector('.r-notes').appendChild(a);
    }
  }

  function run(form) {
    var label = form.getAttribute('data-label');
    var button = form.querySelector('.btn-run');
    button.disabled = true;
    button.classList.add('is-busy');

    var card = template.content.firstElementChild.cloneNode(true);
    card.querySelector('.r-label').textContent = label;
    results.insertBefore(card, results.firstChild);
    while (results.children.length > MAX_RESULTS) { results.removeChild(results.lastChild); }
    refreshEmpty();
    if (window.matchMedia('(max-width: 960px)').matches) {
      card.scrollIntoView({ behavior: 'smooth', block: 'start' });
    } else {
      results.parentNode.scrollTop = 0;
    }

    var started = Date.now();
    var durationEl = card.querySelector('.r-duration');
    var timer = setInterval(function () {
      durationEl.textContent = ((Date.now() - started) / 1000).toFixed(1) + ' 秒経過';
    }, 100);

    fetch(apiUrl, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json' },
      body: new URLSearchParams(new FormData(form)).toString()
    }).then(function (res) {
      return res.json().then(function (data) { return { status: res.status, data: data }; });
    }).then(function (r) {
      if (r.data && r.data.result) {
        fill(card, r.data.result);
      } else {
        failCard(card, label, (r.data && r.data.error) || 'エラーが発生しました (HTTP ' + r.status + ')',
                 r.status === 401 ? r.data.login_url : null);
      }
    }).catch(function () {
      failCard(card, label, 'サーバーに接続できませんでした。ネットワークの状態を確認して、もう一度お試しください。');
    }).then(function () {
      clearInterval(timer);
      button.disabled = false;
      button.classList.remove('is-busy');
    });
  }

  document.addEventListener('submit', function (event) {
    var form = event.target;
    if (!form.classList || !form.classList.contains('cmd-form')) { return; }
    event.preventDefault();
    var message = form.getAttribute('data-confirm');
    if (!message) { run(form); return; }
    if (dialog && typeof dialog.showModal === 'function') {
      pendingForm = form;
      document.getElementById('confirm-message').textContent = message;
      document.getElementById('confirm-command').textContent = form.getAttribute('data-command');
      dialog.returnValue = '';
      dialog.showModal();
    } else if (window.confirm(message)) {
      run(form);
    }
  });

  if (dialog) {
    dialog.addEventListener('close', function () {
      if (dialog.returnValue === 'ok' && pendingForm) { run(pendingForm); }
      pendingForm = null;
    });
  }

  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    // HTTP (非セキュアコンテキスト) 向けの代替手段
    return new Promise(function (resolve, reject) {
      var area = document.createElement('textarea');
      area.value = text;
      area.setAttribute('readonly', '');
      area.className = 'sr-only';
      document.body.appendChild(area);
      area.select();
      var ok = document.execCommand('copy');
      document.body.removeChild(area);
      if (ok) { resolve(); } else { reject(); }
    });
  }

  results.addEventListener('click', function (event) {
    var button = event.target.closest('.r-copy');
    if (!button) { return; }
    var label = button.querySelector('span');
    var text = button.closest('.result').querySelector('.r-output').textContent;
    copyText(text).then(function () {
      label.textContent = 'コピーしました';
    }, function () {
      label.textContent = 'コピーできません';
    }).then(function () {
      setTimeout(function () { label.textContent = 'コピー'; }, 2000);
    });
  });

  clearBtn.addEventListener('click', function () {
    results.textContent = '';
    refreshEmpty();
  });

  // ---- コマンドの絞り込み ----
  var filter = document.getElementById('cmd-filter');
  if (filter) {
    var noMatch = document.getElementById('no-match');
    filter.addEventListener('input', function () {
      var q = filter.value.trim().toLowerCase();
      var visible = 0;
      document.querySelectorAll('.cmd').forEach(function (item) {
        var match = !q || item.getAttribute('data-filter').indexOf(q) !== -1;
        item.hidden = !match;
        if (match) { visible++; }
      });
      document.querySelectorAll('.cmd-group').forEach(function (group) {
        group.hidden = !group.querySelector('.cmd:not([hidden])');
      });
      noMatch.hidden = visible > 0;
    });
    document.addEventListener('keydown', function (event) {
      var tag = (event.target.tagName || '').toLowerCase();
      if (event.key === '/' && tag !== 'input' && tag !== 'textarea' && !event.ctrlKey && !event.metaKey) {
        event.preventDefault();
        filter.focus();
      } else if (event.key === 'Escape' && event.target === filter) {
        filter.value = '';
        filter.dispatchEvent(new Event('input'));
      }
    });
  }

  refreshEmpty();
})();
"""

BASE_TEMPLATE = """<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<title>{{ title }} - SafeExec</title>
<link rel="icon" href="{{ favicon }}">
<style nonce="{{ csp_nonce }}">{{ style|safe }}</style>
</head>
<body>
{{ icons|safe }}
{% if layout == 'auth' %}
<div class="auth">
{{ content|safe }}
<footer class="footer">SafeExec v{{ version }} ・ <a href="https://github.com/monou-jp/SafeExec-OSS" target="_blank" rel="noopener noreferrer">ソースコード</a> (AGPL-3.0)</footer>
</div>
{% else %}
<header class="topbar">
  <div class="topbar-inner">
    <a class="brand" href="{{ base }}/">{{ icon('shield') }}<span>SafeExec</span></a>
    <nav class="tabs" aria-label="メインメニュー">
      <a href="{{ base }}/"{% if active == 'commands' %} aria-current="page"{% endif %}>{{ icon('terminal') }}コマンド</a>
      {% if enable_envinfo %}
      <a href="{{ base }}/envinfo"{% if active == 'envinfo' %} aria-current="page"{% endif %}>{{ icon('server') }}環境情報</a>
      {% endif %}
    </nav>
    <form method="post" action="{{ base }}/logout" class="logout">
      <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
      <button type="submit" class="btn btn-plain btn-sm" aria-label="ログアウト">{{ icon('logout') }}<span>ログアウト</span></button>
    </form>
  </div>
</header>
<main class="container">
{{ content|safe }}
</main>
<footer class="footer">
  SafeExec v{{ version }} ・ &copy; {{ current_year }} <a href="https://monou.jp" target="_blank" rel="noopener noreferrer">門王</a>
  ・ <a href="https://github.com/monou-jp/SafeExec-OSS" target="_blank" rel="noopener noreferrer">ソースコード</a>
  ・ <a href="https://www.gnu.org/licenses/agpl-3.0.html" target="_blank" rel="noopener noreferrer">AGPL-3.0</a>
</footer>
{% endif %}
<script nonce="{{ csp_nonce }}">{{ script|safe }}</script>
</body>
</html>
"""

INDEX_TEMPLATE = """
<div class="page-head">
  <h1>コマンド</h1>
  <p>実行するコマンドの「実行」を押してください。実行できるのは管理者が許可したコマンドだけです。</p>
</div>

{% if error %}
<div class="alert alert-danger" role="alert">{{ icon('alert') }}<div>{{ error }}</div></div>
{% endif %}

{% if not groups %}
<div class="panel"><div class="empty">
  {{ icon('terminal') }}
  <p><strong>実行できるコマンドがありません</strong></p>
  <p>設定ファイルの <code>ALLOWED_COMMANDS</code> にコマンドを追加してください。</p>
</div></div>
{% else %}
<div class="layout">
  <section class="panel" aria-labelledby="commands-heading">
    <div class="panel-head">
      <h2 id="commands-heading">コマンド一覧 <span class="count">{{ command_count }}</span></h2>
    </div>
    {% if command_count > 5 %}
    <div class="search">
      {{ icon('search') }}
      <label for="cmd-filter" class="sr-only">コマンドを絞り込む</label>
      <input type="search" id="cmd-filter" class="input" placeholder="絞り込み" autocomplete="off">
    </div>
    {% endif %}
    {% for group, specs in groups %}
    <div class="cmd-group">
      {% if group %}<h3 class="group-title">{{ group }}</h3>{% endif %}
      <ul class="cmd-list">
        {% for spec in specs %}
        <li class="cmd" data-filter="{{ (spec.label ~ ' ' ~ spec.description ~ ' ' ~ spec.display ~ ' ' ~ group)|lower }}">
          <form method="post" action="{{ base }}/" class="cmd-form" data-label="{{ spec.label }}" data-command="{{ spec.display }}"{% if spec.confirm %} data-confirm="{{ spec.confirm }}"{% endif %}>
            <input type="hidden" name="csrf_token" value="{{ csrf_token }}">
            <input type="hidden" name="command" value="{{ spec.label }}">
            <div>
              <div class="cmd-title">{{ spec.label }}{% if spec.confirm %}<span class="badge badge-warning">要確認</span>{% endif %}</div>
              {% if spec.description %}<p class="cmd-desc">{{ spec.description }}</p>{% endif %}
              <code class="cmd-line" title="{{ spec.display }}">{{ spec.display }}</code>
            </div>
            <button type="submit" class="btn btn-primary btn-run" aria-label="{{ spec.label }} を実行">
              {{ icon('play') }}<span class="spinner" aria-hidden="true"></span><span>実行</span>
            </button>
          </form>
        </li>
        {% endfor %}
      </ul>
    </div>
    {% endfor %}
    <p class="no-match muted" id="no-match" hidden>一致するコマンドはありません。</p>
  </section>

  <section class="panel results-panel" aria-labelledby="results-heading">
    <div class="panel-head">
      <h2 id="results-heading">実行結果</h2>
      <button type="button" class="btn btn-plain btn-sm" id="clear-results"{% if not result %} hidden{% endif %}>{{ icon('trash') }}<span>履歴を消去</span></button>
    </div>
    <div class="panel-body">
      <div id="results" data-api="{{ base }}/api/run" aria-live="polite">{% if result %}{{ result_card(result) }}{% endif %}</div>
      <div class="empty" id="results-empty"{% if result %} hidden{% endif %}>
        {{ icon('terminal') }}
        <p>コマンドを実行すると、ここに結果が表示されます。</p>
      </div>
    </div>
  </section>
</div>

<template id="result-template">{{ result_card() }}</template>

<dialog class="confirm" id="confirm-dialog" aria-labelledby="confirm-title">
  <form method="dialog">
    <h2 class="confirm-title" id="confirm-title">{{ icon('alert') }}実行の確認</h2>
    <p class="confirm-message" id="confirm-message"></p>
    <code class="confirm-command" id="confirm-command"></code>
    <div class="confirm-actions">
      <button type="submit" value="cancel" class="btn btn-ghost" autofocus>キャンセル</button>
      <button type="submit" value="ok" class="btn btn-primary">{{ icon('play') }}実行する</button>
    </div>
  </form>
</dialog>
{% endif %}
"""

ENVINFO_TEMPLATE = """
<div class="page-head">
  <h1>環境情報</h1>
  <p>SafeExec が動作しているサーバーの情報です。</p>
</div>

{% if info.demo %}
<div class="alert alert-info">{{ icon('info') }}<div>デモモードのため、ホスト名・IP アドレス・ユーザー名などはダミーの値を表示しています。</div></div>
{% endif %}

<div class="grid-2">
  <section class="panel" aria-labelledby="system-heading">
    <div class="panel-head"><h2 id="system-heading">システム</h2></div>
    <div class="panel-body">
      <dl class="kv">
        {% for key, value, mono in info.system %}
        <dt>{{ key }}</dt><dd>{% if mono %}<code>{{ value }}</code>{% else %}{{ value }}{% endif %}</dd>
        {% endfor %}
      </dl>
    </div>
  </section>
  <div class="stack">
    <section class="panel" aria-labelledby="memory-heading">
      <div class="panel-head"><h2 id="memory-heading">メモリ</h2></div>
      <div class="panel-body"><pre class="terminal">{{ info.memory }}</pre></div>
    </section>
    <section class="panel" aria-labelledby="disk-heading">
      <div class="panel-head"><h2 id="disk-heading">ディスク</h2></div>
      <div class="panel-body"><pre class="terminal">{{ info.disk }}</pre></div>
    </section>
  </div>
</div>

<h2 class="section-title">ランタイム</h2>
<section class="panel">
  {% for rt in info.runtimes %}
  <div class="runtime">
    <div class="runtime-head">
      <h3>{{ rt.name }}</h3>
      {% if rt.installed %}
      <code>{{ rt.version or 'バージョン不明' }}</code>
      {% else %}
      <span class="badge badge-neutral">見つかりません</span>
      {% endif %}
    </div>
    {% if rt.installed %}
    <div class="runtime-path"><code>{{ rt.path }}</code></div>
    {% if rt.packages %}
    <details>
      <summary>パッケージ一覧 ({{ rt.package_tool }})</summary>
      <pre class="terminal">{{ rt.packages }}</pre>
    </details>
    {% else %}
    <div class="runtime-path">パッケージ一覧を取得できません ({{ rt.package_tool }} が見つからないか、応答がありません)</div>
    {% endif %}
    {% endif %}
  </div>
  {% endfor %}
</section>
"""

LOGIN_TEMPLATE = """
<main class="panel auth-card">
  <div class="auth-logo">{{ icon('shield') }}</div>
  <h1>SafeExec にログイン</h1>
  {% if demo_password %}
  <p class="auth-lead">これは SafeExec の公開デモです。下のパスワードでログインして、画面や動作をお試しください。</p>
  <div class="demo-credential" role="note">
    <div>
      <div class="demo-credential-label">デモ用パスワード</div>
      <code id="demo-password">{{ demo_password }}</code>
    </div>
    <button type="button" class="btn btn-plain" id="fill-demo-password" hidden>入力する</button>
  </div>
  {% else %}
  <p class="auth-lead">管理者から伝えられたパスワードを入力してください。</p>
  {% endif %}
  {% if error %}
  <div class="alert {{ 'alert-warning' if locked else 'alert-danger' }}" role="alert">{{ icon('alert') }}<div>{{ error }}</div></div>
  {% endif %}
  <form method="post" action="{{ base }}/login">
    <div class="field">
      <label for="password">パスワード</label>
      <div class="password">
        <input type="password" class="input" id="password" name="password" autocomplete="current-password" required autofocus>
        <button type="button" class="btn btn-plain toggle" id="toggle-password" aria-label="パスワードを表示" aria-pressed="false">{{ icon('eye') }}</button>
      </div>
    </div>
    <button type="submit" class="btn btn-primary btn-block">ログイン</button>
  </form>
</main>
"""

ERROR_TEMPLATE = """
<main class="panel auth-card">
  <div class="auth-logo">{{ icon('alert') }}</div>
  <h1>{{ heading }}</h1>
  <p class="auth-lead">{{ message }}</p>
  {% if link %}<a class="btn btn-primary btn-block" href="{{ link }}">{{ link_text }}</a>{% endif %}
</main>
"""

NOT_FOUND_TEMPLATE = """
<div class="panel"><div class="empty">
  {{ icon('info') }}
  <p><strong>{{ heading }}</strong></p>
  <p>{{ message }}</p>
</div></div>
"""


def render_template(template_str, **kwargs):
    # マクロ定義の分の空行が先頭に入らないようにする
    return jinja_env.from_string(MACROS + template_str).render(**kwargs).lstrip()


def result_view(spec, result, settings):
    """実行結果を画面表示 / JSON 用の辞書にする"""
    if result.error:
        state, status = "danger", "起動失敗"
    elif result.timed_out:
        state, status = "danger", "タイムアウト"
    elif result.returncode == 0:
        state, status = "success", "成功"
    else:
        state, status = "warning", "失敗"
    notes = []
    if result.error:
        notes.append("コマンドを起動できませんでした: %s" % result.error)
    if result.timed_out:
        notes.append("制限時間 (%d 秒) を超えたため強制終了しました。" % spec.timeout)
    if result.truncated:
        notes.append("出力が上限 (%s) を超えたため、途中までを表示しています。"
                     % _format_bytes(settings.max_output_bytes))
    exit_text = ""
    if result.returncode is not None and not result.timed_out:
        exit_text = "終了コード %d" % result.returncode
    return {
        "label": spec.label,
        "state": state,
        "status": status,
        "returncode": result.returncode,
        "exit_text": exit_text,
        "duration": "%.2f 秒" % result.duration,
        "finished_at": datetime.datetime.now().strftime("%H:%M:%S"),
        "output": result.output,
        "notes": notes,
        "timed_out": result.timed_out,
        "truncated": result.truncated,
        "error": result.error,
    }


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
    """アプリケーションの設置パス (リンクやリダイレクト先の起点)

    CGI などでサブパスに配置された場合でも正しくリンクできるようにする。
    """
    env = request.environ
    script = env.get("SCRIPT_NAME", "").rstrip("/")
    path_info = env.get("PATH_INFO", "")
    # LiteSpeed などは書き換え (RewriteRule) 経由の CGI で SCRIPT_NAME に PATH_INFO を含めることがある
    if path_info not in ("", "/") and script.endswith(path_info):
        script = script[:-len(path_info)].rstrip("/")

    # 書き換えで index.py を URL から隠している場合 (/login → /index.py/login) は、
    # 実際に要求された URL に合わせて index.py を付けない
    uri = env.get("REQUEST_URI")
    if uri is not None:
        uri_path = uri.split("?", 1)[0]
        if path_info in ("", "/"):
            prefix = uri_path
        elif uri_path.endswith(path_info):
            prefix = uri_path[:-len(path_info)]
        else:
            prefix = None
        # リクエスト由来の値をそのまま使うと任意の場所へリダイレクトできてしまうため、
        # 候補はサイトのルートか SCRIPT_NAME のどちらかに限る
        if prefix is not None and prefix.rstrip("/") == "":
            return ""
    return script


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
    return request.forms.getunicode(name)


def check_csrf(settings, session_id):
    token = form_value("csrf_token") or ""
    return _safe_equals(token, csrf_token_for(settings, session_id))


def _new_nonce():
    nonce = secrets.token_urlsafe(16)
    request.environ["safeexec.csp_nonce"] = nonce
    return nonce


def render_page(title, content_template, session_id=None, status=200, layout="app", active=None, **kwargs):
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
        layout=layout,
        active=active,
        enable_envinfo=bool(settings and settings.enable_envinfo),
        csrf_token=csrf,
        csp_nonce=nonce,
        style=STYLE,
        script=SCRIPT,
        icons=ICONS,
        favicon=FAVICON,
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
    # 画面に必要なものはすべて HTML に埋め込んでいるため、外部ドメインは一切許可しない
    response.set_header(
        "Content-Security-Policy",
        "default-src 'none'; script-src 'nonce-%s'; style-src 'nonce-%s'; img-src 'self' data:; "
        "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'" % (nonce, nonce),
    )
    response.set_header("X-Frame-Options", "DENY")
    response.set_header("X-Content-Type-Options", "nosniff")
    response.set_header("Referrer-Policy", "no-referrer")
    response.set_header("Cache-Control", "no-store")
    if is_https():
        response.set_header("Strict-Transport-Security", "max-age=31536000")


def _config_error_page():
    get_logger().error("Request rejected because of configuration error")
    return render_page(
        "設定エラー", ERROR_TEMPLATE, status=503, layout="auth",
        heading="設定エラー",
        message="SafeExec の設定に問題があるため利用できません。管理者はサーバーのログを確認するか、"
                "python index.py --check-config を実行して原因を確認してください。",
    )


def _require_settings():
    settings = current_settings()
    if settings is None:
        body = _config_error_page()
        raise HTTPResponse(body, status=503, headers=dict(response.headerlist))
    return settings


def _require_login():
    settings = _require_settings()
    session_id = current_session(settings)
    if not session_id:
        redirect_to("/login")
    return settings, session_id


def execute_request(settings, session_id):
    """フォームで指定されたコマンドを実行する。(結果, エラーメッセージ, HTTP ステータス) を返す"""
    log = get_logger()
    ip = client_ip(settings)
    if not check_csrf(settings, session_id):
        log.warning("CSRF token mismatch on command execution (IP: %s)", _clean(ip))
        return None, "画面の有効期限が切れたか、不正なリクエストです。ページを再読み込みしてからやり直してください。", 400
    label = form_value("command")
    spec = settings.commands.get(label) if label is not None else None
    if spec is None:
        log.warning("Unauthorized command attempted: %s (IP: %s)", _clean(label), _clean(ip))
        return None, "許可されていないコマンドです。ページを再読み込みしてください。", 400
    log.info("Command execution requested: %s (IP: %s)", _clean(label), _clean(ip))
    result = run_command(spec, settings.max_output_bytes, settings.output_encoding)
    if result.error:
        log.error("Command failed to start: %s, Error: %s", _clean(label), _clean(result.error))
    elif result.timed_out:
        log.warning("Command timed out after %ss: %s", spec.timeout, _clean(label))
    else:
        log.info("Command finished: %s (exit code %s, %.2fs)", _clean(label), result.returncode, result.duration)
    return result_view(spec, result, settings), None, 200


def _grouped_commands(settings):
    groups = []
    index_of = {}
    for spec in settings.commands.values():
        if spec.group not in index_of:
            index_of[spec.group] = len(groups)
            groups.append((spec.group, []))
        groups[index_of[spec.group]][1].append(spec)
    # グループ指定のないコマンドを先頭に表示する
    groups.sort(key=lambda g: g[0] != "")
    return groups


@app.route("/", method=["GET", "POST"])
def index():
    settings, session_id = _require_login()
    result = error = None
    status = 200
    if request.method == "POST":
        # JavaScript が無効な場合はフォーム送信で実行する
        result, error, status = execute_request(settings, session_id)
    return render_page(
        "コマンド", INDEX_TEMPLATE, session_id=session_id, status=status, active="commands",
        groups=_grouped_commands(settings), command_count=len(settings.commands),
        result=result, error=error,
    )


@app.post("/api/run")
def api_run():
    settings = current_settings()
    if settings is None:
        response.status = 503
        return {"ok": False, "error": "SafeExec の設定に問題があるため利用できません。"}
    session_id = current_session(settings)
    if not session_id:
        response.status = 401
        return {"ok": False, "error": "ログインの有効期限が切れました。もう一度ログインしてください。",
                "login_url": base_path() + "/login"}
    result, error, status = execute_request(settings, session_id)
    response.status = status
    return {"ok": error is None, "error": error, "result": result}


@app.route("/api/version")
def api_version():
    return {"version": __version__, "system": "SafeExec-OSS", "status": "OK"}


@app.route("/envinfo")
def envinfo():
    settings, session_id = _require_login()
    if not settings.enable_envinfo:
        return render_page("環境情報", NOT_FOUND_TEMPLATE, session_id=session_id, status=404, active="envinfo",
                           heading="環境情報ページは無効です",
                           message="管理者の設定 (ENABLE_ENVINFO) により、このページは表示されません。")
    return render_page("環境情報", ENVINFO_TEMPLATE, session_id=session_id, active="envinfo",
                       info=collect_envinfo(settings))


@app.route("/login", method=["GET", "POST"])
def login():
    settings = _require_settings()
    if request.method == "GET" and current_session(settings):
        redirect_to("/")

    error = None
    locked = False
    if request.method == "POST":
        ip = client_ip(settings)
        throttle = _state["throttle"]
        if throttle.is_locked(ip):
            get_logger().warning("Login rejected because of too many failures (IP: %s)", _clean(ip))
            error = ("ログインの失敗が続いたため、一時的にログインを制限しています。"
                     "%d 分ほど待ってから、もう一度お試しください。" % max(1, settings.login_lockout_seconds // 60))
            locked = True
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
            error = "パスワードが違います。"
            response.status = 401

    return render_page("ログイン", LOGIN_TEMPLATE, status=response.status_code, layout="auth",
                       error=error, locked=locked,
                       demo_password=settings.demo_password if settings.demo_mode else "")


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


def _make_console_safe():
    """日本語を表示できないコンソール (英語版 Windows の cp1252 など) でも異常終了しないようにする"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass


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
    _make_console_safe()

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
        if settings.demo_mode:
            print("  デモモード    : 有効%s" % (" (ログイン画面にパスワードを表示)" if settings.demo_password else ""))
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
