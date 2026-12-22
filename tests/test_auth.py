import os
import time
import unittest
from unittest import mock

from helpers import TEST_PASSWORD, AppTestCase, index


class AuthTest(AppTestCase):
    def setUp(self):
        super().setUp()
        # 失敗時の待機でテストが遅くならないようにする
        patcher = mock.patch.object(index.time, "sleep")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_unauthenticated_redirects_to_login(self):
        for path in ("/", "/envinfo"):
            with self.subTest(path=path):
                res = self.request(path)
                self.assertEqual(res.status_code, 303)
                self.assertTrue(res.header("Location").endswith("/login"))

    def test_login_page(self):
        res = self.request("/login")
        self.assertEqual(res.status_code, 200)
        self.assertIn("<title>ログイン - SafeExec</title>", res.text)
        self.assertTrue(res.text.startswith("<!DOCTYPE html>"))

    def test_login_success_sets_hardened_cookie(self):
        res = self.login()
        self.assertEqual(res.status_code, 303)
        cookie = res.header("Set-Cookie")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("samesite=strict", cookie.lower())
        # パスワードそのものを Cookie に入れていないこと
        self.assertNotIn(TEST_PASSWORD, cookie)
        self.assertEqual(self.request("/").status_code, 200)

    def test_secure_cookie_on_https(self):
        res = self.request("/login", "POST", {"password": TEST_PASSWORD},
                           environ={"wsgi.url_scheme": "https"})
        self.assertIn("Secure", res.header("Set-Cookie"))
        self.assertIn("Strict-Transport-Security", dict(res.headers))

    def test_login_failure(self):
        res = self.login("wrong-password")
        self.assertEqual(res.status_code, 401)
        self.assertIn("パスワードが違います", res.text)
        self.assertIsNone(self.cookie)

    def test_old_style_cookie_is_rejected(self):
        # v1.2 以前は auth=<平文パスワード> で認証していた
        res = self.request("/", cookie="auth=%s" % TEST_PASSWORD)
        self.assertEqual(res.status_code, 303)

    def test_forged_and_expired_tokens_rejected(self):
        token = index.create_session_token(self.settings)
        expires, nonce, sig = token.split(".")
        forged = "%d.%s.%s" % (int(expires) + 1000, nonce, sig)
        self.assertIsNone(index.parse_session_token(self.settings, forged))
        self.assertIsNone(index.parse_session_token(self.settings, "a.b.ｃ"))
        self.assertIsNone(index.parse_session_token(self.settings, "garbage"))
        expired = index.create_session_token(self.settings, now=time.time() - 10 ** 6)
        self.assertIsNone(index.parse_session_token(self.settings, expired))
        self.assertIsNotNone(index.parse_session_token(self.settings, token))

    def test_password_change_invalidates_sessions(self):
        token = index.create_session_token(self.settings)
        other = index.Settings({"PASSWORD": "another-password-123"})
        self.assertIsNone(index.parse_session_token(other, token))

    def test_logout_requires_post_and_csrf(self):
        self.login()
        # GET ではログアウトしない (CSRF 対策)
        res = self.request("/logout")
        self.assertEqual(res.status_code, 303)
        self.assertIsNone(res.header("Set-Cookie"))
        # CSRF トークンなしの POST も無視する
        res = self.request("/logout", "POST", {})
        self.assertIsNone(res.header("Set-Cookie"))
        res = self.request("/logout", "POST", {"csrf_token": self.csrf()})
        self.assertEqual(res.status_code, 303)
        self.assertTrue(res.header("Location").endswith("/login"))
        self.assertIn(index.SESSION_COOKIE, res.header("Set-Cookie"))

    def test_lockout_after_repeated_failures(self):
        for _ in range(self.settings.login_max_attempts):
            self.assertEqual(self.login("wrong").status_code, 401)
        res = self.login(TEST_PASSWORD)
        self.assertEqual(res.status_code, 429)
        self.assertIsNone(self.cookie)
        # 別の IP からはログインできる
        res = self.request("/login", "POST", {"password": TEST_PASSWORD}, environ={"REMOTE_ADDR": "10.0.0.2"})
        self.assertEqual(res.status_code, 303)
        # 状態はファイルに保存される (CGI でも有効)
        self.assertTrue(os.path.exists(self.settings.lockout_file))

    def test_forwarded_for_ignored_by_default(self):
        for i in range(self.settings.login_max_attempts):
            self.request("/login", "POST", {"password": "wrong"},
                         environ={"HTTP_X_FORWARDED_FOR": "203.0.113.%d" % i})
        # X-Forwarded-For を偽装してもロックを回避できない
        res = self.request("/login", "POST", {"password": TEST_PASSWORD},
                           environ={"HTTP_X_FORWARDED_FOR": "198.51.100.1"})
        self.assertEqual(res.status_code, 429)

    def test_lockout_expires(self):
        throttle = index.LoginThrottle(self.settings)
        past = time.time() - self.settings.login_lockout_seconds - 1
        for _ in range(self.settings.login_max_attempts):
            throttle.record_failure("1.2.3.4", now=past)
        self.assertFalse(throttle.is_locked("1.2.3.4"))
        self.assertTrue(throttle.is_locked("1.2.3.4", now=past + 1))

    def test_cgi_subpath_links_and_cookie_path(self):
        env = {"SCRIPT_NAME": "/cgi-bin/index.py"}
        res = self.request("/", environ=env)
        self.assertEqual(res.header("Location"), "http://127.0.0.1/cgi-bin/index.py/login")
        res = self.request("/login", "POST", {"password": TEST_PASSWORD}, environ=env)
        self.assertIn("Path=/cgi-bin/index.py", res.header("Set-Cookie"))
        self.cookie = "%s=%s" % (index.SESSION_COOKIE, res.cookies()[index.SESSION_COOKIE].value)
        page = self.request("/", environ=env).text
        self.assertIn('href="/cgi-bin/index.py/envinfo"', page)
        self.assertIn('action="/cgi-bin/index.py/"', page)


if __name__ == "__main__":
    unittest.main()
