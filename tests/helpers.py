"""テスト用の共通ヘルパー"""

import io
import os
import shutil
import sys
import tempfile
import unittest
from http.cookies import SimpleCookie
from urllib.parse import urlencode
from wsgiref.util import setup_testing_defaults

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import index  # noqa: E402

TEST_PASSWORD = "correct-horse-battery"


def make_settings(tmpdir, **overrides):
    raw = {
        "PASSWORD_HASH": index.hash_password(TEST_PASSWORD, iterations=1000),
        "ALLOWED_COMMANDS": {
            "echo": [sys.executable, "-c", "print('hello safeexec')"],
            "日本語コマンド": {
                "command": [sys.executable, "-c", "print('japanese ok')"],
                "description": "日本語の表示名",
            },
        },
        "LOG_FILE": "test.log",
        "LOCKOUT_FILE": "lockout.json",
    }
    raw.update(overrides)
    return index.Settings(raw, config_path=os.path.join(tmpdir, "config.json"))


class Response:
    def __init__(self, status, headers, body):
        self.status = status
        self.status_code = int(status.split()[0])
        self.headers = headers
        self.body = body
        self.text = body.decode("utf-8", errors="replace")

    def header(self, name):
        for k, v in self.headers:
            if k.lower() == name.lower():
                return v
        return None

    def cookies(self):
        jar = SimpleCookie()
        for k, v in self.headers:
            if k.lower() == "set-cookie":
                jar.load(v)
        return jar


class AppTestCase(unittest.TestCase):
    settings_overrides = {}

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="safeexec-test-")
        self.settings = make_settings(self.tmpdir, **self.settings_overrides)
        index.configure(self.settings)
        self.cookie = None

    def tearDown(self):
        index.setup_logging(None)  # ログファイルを閉じてから削除する
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def request(self, path, method="GET", data=None, cookie=None, environ=None):
        env = {"PATH_INFO": path, "REQUEST_METHOD": method, "REMOTE_ADDR": "127.0.0.1"}
        if data is not None:
            body = urlencode(data).encode("utf-8")
            env["CONTENT_TYPE"] = "application/x-www-form-urlencoded"
            env["CONTENT_LENGTH"] = str(len(body))
            env["wsgi.input"] = io.BytesIO(body)
        cookie = cookie if cookie is not None else self.cookie
        if cookie:
            env["HTTP_COOKIE"] = cookie
        env.update(environ or {})
        setup_testing_defaults(env)
        captured = {}

        def start_response(status, headers, exc_info=None):
            captured["status"] = status
            captured["headers"] = headers

        body = b"".join(index.app(env, start_response))
        return Response(captured["status"], captured["headers"], body)

    def login(self, password=TEST_PASSWORD):
        res = self.request("/login", "POST", {"password": password})
        morsel = res.cookies().get(index.SESSION_COOKIE)
        if morsel is not None and morsel.value:
            self.cookie = "%s=%s" % (index.SESSION_COOKIE, morsel.value)
        return res

    def csrf(self):
        session_id = index.parse_session_token(self.settings, self.cookie.split("=", 1)[1])
        return index.csrf_token_for(self.settings, session_id)
