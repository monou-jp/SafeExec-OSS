import json
import os
import sys
import unittest

from helpers import AppTestCase, index, make_settings

PY = sys.executable
# フォーム送信 (JavaScript 無効時) でサーバー側が描画する実行結果カード
RESULT_CARD = "data-server-result>"


class CommandPageTest(AppTestCase):
    def setUp(self):
        super().setUp()
        self.login()

    def test_index_lists_commands(self):
        res = self.request("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn("日本語コマンド", res.text)
        self.assertIn('name="csrf_token"', res.text)

    def test_execute_allowed_command(self):
        # JavaScript が無効な場合のフォーム送信による実行
        res = self.request("/", "POST", {"command": "echo", "csrf_token": self.csrf()})
        self.assertEqual(res.status_code, 200)
        self.assertIn(RESULT_CARD, res.text)
        self.assertIn("hello safeexec", res.text)
        self.assertIn("終了コード 0", res.text)
        self.assertIn('badge-success">成功', res.text)

    def test_execute_japanese_label(self):
        # v1.2 以前はフォーム値の文字コード処理の不具合で日本語の表示名を実行できなかった
        res = self.request("/", "POST", {"command": "日本語コマンド", "csrf_token": self.csrf()})
        self.assertEqual(res.status_code, 200)
        self.assertIn("japanese ok", res.text)

    def test_unknown_command_rejected(self):
        res = self.request("/", "POST", {"command": "rm -rf /", "csrf_token": self.csrf()})
        self.assertEqual(res.status_code, 400)
        self.assertIn("許可されていないコマンド", res.text)
        self.assertNotIn(RESULT_CARD, res.text)

    def test_csrf_required(self):
        for data in ({"command": "echo"}, {"command": "echo", "csrf_token": "bogus"},
                     {"command": "echo", "csrf_token": "非ASCII"}):
            with self.subTest(data=data):
                res = self.request("/", "POST", data)
                self.assertEqual(res.status_code, 400)
                self.assertNotIn(RESULT_CARD, res.text)
                self.assertIn("有効期限が切れたか", res.text)

    def test_output_is_html_escaped(self):
        settings = make_settings(self.tmpdir, ALLOWED_COMMANDS={
            "xss": [PY, "-c", "print('<script>alert(1)</script>')"]})
        index.configure(settings)
        self.settings = settings
        self.login()
        res = self.request("/", "POST", {"command": "xss", "csrf_token": self.csrf()})
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", res.text)
        self.assertNotIn("<script>alert(1)", res.text)

    def test_security_headers(self):
        res = self.request("/")
        headers = dict(res.headers)
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        csp = headers.get("Content-Security-Policy", "")
        self.assertIn("frame-ancestors 'none'", csp)
        # 外部の CDN などに依存しない
        self.assertNotIn("https:", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertNotIn("cdn.jsdelivr.net", res.text)
        self.assertEqual(headers.get("Cache-Control"), "no-store")

    def test_inline_scripts_and_styles_carry_csp_nonce(self):
        res = self.request("/")
        csp = dict(res.headers)["Content-Security-Policy"]
        nonce = csp.split("'nonce-")[1].split("'")[0]
        self.assertEqual(res.text.count("<script"), res.text.count('<script nonce="%s"' % nonce))
        self.assertEqual(res.text.count("<style"), res.text.count('<style nonce="%s"' % nonce))

    def test_command_execution_is_logged(self):
        self.request("/", "POST", {"command": "echo", "csrf_token": self.csrf()})
        with open(self.settings.log_file, encoding="utf-8") as f:
            log = f.read()
        self.assertIn("Command execution requested: echo", log)
        self.assertIn("exit code 0", log)

    def test_log_injection_is_escaped(self):
        self.request("/", "POST", {"command": "evil\nFAKE - INFO - Successful login", "csrf_token": self.csrf()})
        with open(self.settings.log_file, encoding="utf-8") as f:
            lines = f.read().splitlines()
        self.assertFalse(any(line.startswith("FAKE") for line in lines))

    def test_version_api_is_public(self):
        res = self.request("/api/version", cookie="")
        self.assertEqual(res.status_code, 200)
        self.assertIn(index.__version__, res.text)


class ApiRunTest(AppTestCase):
    def setUp(self):
        super().setUp()
        self.login()

    def api(self, data, cookie=None):
        res = self.request("/api/run", "POST", data, cookie=cookie)
        return res, json.loads(res.text)

    def test_success(self):
        res, data = self.api({"command": "日本語コマンド", "csrf_token": self.csrf()})
        self.assertEqual(res.status_code, 200)
        self.assertTrue(data["ok"])
        result = data["result"]
        self.assertEqual(result["label"], "日本語コマンド")
        self.assertEqual(result["state"], "success")
        self.assertEqual(result["returncode"], 0)
        self.assertIn("japanese ok", result["output"])
        self.assertIn("application/json", res.header("Content-Type"))

    def test_failed_command_state(self):
        settings = make_settings(self.tmpdir, ALLOWED_COMMANDS={"fail": [PY, "-c", "raise SystemExit(2)"]})
        index.configure(settings)
        self.settings = settings
        self.login()
        _, data = self.api({"command": "fail", "csrf_token": self.csrf()})
        self.assertEqual(data["result"]["state"], "warning")
        self.assertEqual(data["result"]["exit_text"], "終了コード 2")

    def test_requires_login(self):
        res, data = self.api({"command": "echo"}, cookie="")
        self.assertEqual(res.status_code, 401)
        self.assertFalse(data["ok"])
        self.assertTrue(data["login_url"].endswith("/login"))

    def test_requires_csrf(self):
        res, data = self.api({"command": "echo", "csrf_token": "bogus"})
        self.assertEqual(res.status_code, 400)
        self.assertIsNone(data["result"])

    def test_unknown_command(self):
        res, data = self.api({"command": "rm -rf /", "csrf_token": self.csrf()})
        self.assertEqual(res.status_code, 400)
        self.assertIn("許可されていない", data["error"])

    def test_get_not_allowed(self):
        self.assertEqual(self.request("/api/run").status_code, 405)


class CommandListTest(AppTestCase):
    settings_overrides = {"ALLOWED_COMMANDS": {
        "稼働時間": "uptime",
        "再起動": {"command": ["systemctl", "restart", "nginx"], "group": "Web", "confirm": True},
        "ログ": {"command": "tail log", "group": "Web", "confirm": "本当に？", "description": "説明文"},
    }}

    def setUp(self):
        super().setUp()
        self.login()

    def test_groups_and_confirm(self):
        page = self.request("/").text
        self.assertIn('<h3 class="group-title">Web</h3>', page)
        # グループなしのコマンドが先頭
        self.assertLess(page.index("稼働時間</div>"), page.index('<h3 class="group-title">'))
        self.assertIn('data-confirm="「再起動」を実行します。よろしいですか？"', page)
        self.assertIn('data-confirm="本当に？"', page)
        self.assertIn("説明文", page)
        self.assertIn("systemctl restart nginx", page)
        self.assertNotIn('id="cmd-filter"', page)  # 5 件以下なら絞り込み欄は出さない

    def test_filter_shown_for_many_commands(self):
        commands = {"cmd%d" % i: "echo %d" % i for i in range(8)}
        index.configure(make_settings(self.tmpdir, ALLOWED_COMMANDS=commands))
        self.settings = index.current_settings()
        self.login()
        self.assertIn('id="cmd-filter"', self.request("/").text)

    def test_empty_commands(self):
        index.configure(make_settings(self.tmpdir, ALLOWED_COMMANDS={}))
        self.settings = index.current_settings()
        self.login()
        self.assertIn("実行できるコマンドがありません", self.request("/").text)


class RunCommandTest(unittest.TestCase):
    def spec(self, command, timeout=10, shell=False, cwd=None):
        return index.CommandSpec("t", command, shell, timeout, cwd, "")

    def test_stdout_and_stderr_are_merged(self):
        code = "import sys; print('out'); sys.stdout.flush(); print('err', file=sys.stderr)"
        result = index.run_command(self.spec([PY, "-c", code]), 1024 * 1024)
        self.assertIn("out", result.output)
        self.assertIn("err", result.output)
        self.assertEqual(result.returncode, 0)

    def test_nonzero_exit_code(self):
        result = index.run_command(self.spec([PY, "-c", "raise SystemExit(3)"]), 1024)
        self.assertEqual(result.returncode, 3)

    def test_timeout_kills_process(self):
        result = index.run_command(self.spec([PY, "-c", "import time; time.sleep(30)"], timeout=1), 1024)
        self.assertTrue(result.timed_out)
        self.assertLess(result.duration, 15)

    def test_output_is_truncated(self):
        result = index.run_command(self.spec([PY, "-c", "print('x' * 100000)"]), 2048)
        self.assertTrue(result.truncated)
        self.assertEqual(len(result.output), 2048)

    def test_missing_executable(self):
        result = index.run_command(self.spec(["safeexec-no-such-command-xyz"]), 1024)
        self.assertIsNotNone(result.error)

    def test_shell_command(self):
        result = index.run_command(self.spec("echo shell-ok", shell=True), 1024)
        self.assertIn("shell-ok", result.output)

    def test_cwd(self):
        cwd = os.path.dirname(os.path.abspath(__file__))
        result = index.run_command(self.spec([PY, "-c", "import os; print(os.getcwd())"], cwd=cwd), 4096)
        self.assertEqual(os.path.normcase(result.output.strip()), os.path.normcase(cwd))

    def test_decode_output(self):
        self.assertEqual(index.decode_output("日本語".encode("utf-8")), "日本語")
        self.assertEqual(index.decode_output("日本語".encode("cp932"), "cp932"), "日本語")
        # 改行コードは LF に揃える (コピーした結果の改行が混在しないように)
        self.assertEqual(index.decode_output(b"a\r\nb\r\n"), "a\nb\n")
        # 不正なバイト列でも例外にならない
        self.assertIsInstance(index.decode_output(b"\xff\xfe\xfa"), str)


if __name__ == "__main__":
    unittest.main()
