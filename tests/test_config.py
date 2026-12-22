import json
import os
import shutil
import sys
import tempfile
import unittest

from helpers import TEST_PASSWORD, index, make_settings


class ConfigTest(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="safeexec-test-")

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def write(self, data, name="config.json"):
        path = os.path.join(self.tmpdir, name)
        with open(path, "w", encoding="utf-8") as f:
            if isinstance(data, str):
                f.write(data)
            else:
                json.dump(data, f, ensure_ascii=False)
        return path

    def test_missing_config_fails_closed(self):
        with self.assertRaises(index.ConfigError):
            index.load_config(os.path.join(self.tmpdir, "nope.json"))

    def test_invalid_json_fails_closed(self):
        # 以前は既定パスワードにフォールバックしていた
        with self.assertRaises(index.ConfigError):
            index.load_config(self.write("{ invalid json"))

    def test_default_password_rejected(self):
        for pw in ("adminpass", "", "short"):
            with self.subTest(pw=pw):
                with self.assertRaises(index.ConfigError):
                    index.Settings({"PASSWORD": pw, "ALLOWED_COMMANDS": {}})

    def test_example_config_is_valid_except_password(self):
        example = os.path.join(index.BASE_DIR, "config.example.json")
        with open(example, encoding="utf-8") as f:
            raw = json.load(f)
        # サンプルのままでは起動できないこと
        with self.assertRaises(index.ConfigError):
            index.Settings(dict(raw))
        raw["PASSWORD_HASH"] = index.hash_password(TEST_PASSWORD, iterations=1000)
        settings = index.Settings(raw, config_path=self.write(raw))
        self.assertTrue(settings.commands)

    def test_plain_password_accepted(self):
        path = self.write({"PASSWORD": "a-long-enough-password", "ALLOWED_COMMANDS": {"date": "date"}})
        settings = index.load_config(path)
        self.assertTrue(index.verify_password("a-long-enough-password", settings))
        self.assertFalse(index.verify_password("wrong", settings))

    def test_utf8_bom_is_accepted(self):
        path = os.path.join(self.tmpdir, "config.json")
        with open(path, "w", encoding="utf-8-sig") as f:
            json.dump({"PASSWORD": "a-long-enough-password"}, f)
        self.assertIsNotNone(index.load_config(path))

    def test_relative_paths_resolve_against_config_dir(self):
        settings = make_settings(self.tmpdir, LOG_FILE="logs/app.log")
        self.assertEqual(settings.log_file, os.path.join(self.tmpdir, "logs/app.log"))

    def test_empty_log_file_means_stderr(self):
        self.assertIsNone(make_settings(self.tmpdir, LOG_FILE="").log_file)

    def test_command_formats(self):
        settings = make_settings(self.tmpdir, ALLOWED_COMMANDS={
            "string": "echo hi",
            "list": ["echo", "hi"],
            "object": {"command": "echo hi", "shell": False, "timeout": 5, "description": "d"},
        })
        self.assertTrue(settings.commands["string"].shell)
        self.assertFalse(settings.commands["list"].shell)
        obj = settings.commands["object"]
        self.assertFalse(obj.shell)
        self.assertEqual(obj.timeout, 5)
        self.assertEqual(obj.description, "d")

    def test_group_and_confirm(self):
        settings = make_settings(self.tmpdir, ALLOWED_COMMANDS={
            "a": {"command": "x", "group": " G ", "confirm": True},
            "b": {"command": "x", "confirm": "msg"},
            "c": "x",
        })
        self.assertEqual(settings.commands["a"].group, "G")
        self.assertIn("「a」", settings.commands["a"].confirm)
        self.assertEqual(settings.commands["b"].confirm, "msg")
        self.assertEqual(settings.commands["c"].confirm, "")
        with self.assertRaises(index.ConfigError):
            make_settings(self.tmpdir, ALLOWED_COMMANDS={"a": {"command": "x", "confirm": 1}})

    def test_check_config_cli_survives_non_utf8_console(self):
        # 英語版 Windows (cp1252) のコンソールでも日本語の出力で異常終了しない
        import io
        raw = {"PASSWORD_HASH": index.hash_password(TEST_PASSWORD, iterations=1000),
               "ALLOWED_COMMANDS": {"日本語": "date"}}
        path = self.write(raw)
        original = sys.stdout
        sys.stdout = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
        try:
            self.assertEqual(index.main(["--check-config", "-c", path]), 0)
        finally:
            sys.stdout = original

    def test_invalid_commands_rejected(self):
        bad = [
            {"x": ""},
            {"x": 123},
            {"x": {"command": ["a"], "shell": True}},
            {"x": {"command": "a", "timeout": 0}},
            ["not", "a", "dict"],
        ]
        for commands in bad:
            with self.subTest(commands=commands):
                with self.assertRaises(index.ConfigError):
                    make_settings(self.tmpdir, ALLOWED_COMMANDS=commands)

    def test_invalid_types_rejected(self):
        for key, value in (("PORT", "8082"), ("PORT", 70000), ("CGI_MODE", "yes"), ("COOKIE_SECURE", "x")):
            with self.subTest(key=key, value=value):
                with self.assertRaises(index.ConfigError):
                    make_settings(self.tmpdir, **{key: value})

    def test_unknown_keys_are_reported(self):
        self.assertEqual(make_settings(self.tmpdir, TYPO_KEY=1).unknown_keys, ["TYPO_KEY"])

    def test_check_config_cli(self):
        raw = {"PASSWORD_HASH": index.hash_password(TEST_PASSWORD, iterations=1000),
               "ALLOWED_COMMANDS": {"date": "date"}}
        self.assertEqual(index.main(["--check-config", "-c", self.write(raw)]), 0)
        self.assertEqual(index.main(["--check-config", "-c", self.write("{")]), 1)

    def test_init_app_with_broken_config_serves_503(self):
        try:
            self.assertIsNotNone(index.init_app(self.write("{")))
            from helpers import AppTestCase  # noqa: F401
            from wsgiref.util import setup_testing_defaults
            env = {"PATH_INFO": "/login", "REQUEST_METHOD": "GET"}
            setup_testing_defaults(env)
            status = {}
            body = b"".join(index.app(env, lambda s, h, e=None: status.setdefault("s", s)))
            self.assertTrue(status["s"].startswith("503"))
            self.assertNotIn(b"Traceback", body)
        finally:
            index.setup_logging(None)


class PasswordHashTest(unittest.TestCase):
    def test_roundtrip(self):
        encoded = index.hash_password("secret-password", iterations=1000)
        settings = index.Settings({"PASSWORD_HASH": encoded})
        self.assertTrue(index.verify_password("secret-password", settings))
        self.assertFalse(index.verify_password("secret-passwore", settings))
        self.assertFalse(index.verify_password("", settings))
        self.assertFalse(index.verify_password(None, settings))

    def test_salt_is_random(self):
        self.assertNotEqual(index.hash_password("x" * 10, iterations=1000),
                            index.hash_password("x" * 10, iterations=1000))

    def test_malformed_hash_rejected(self):
        for value in ("plain", "md5$1$a$b", "pbkdf2_sha256$x$a$b", "pbkdf2_sha256$1000$$"):
            with self.subTest(value=value):
                with self.assertRaises(index.ConfigError):
                    index.Settings({"PASSWORD_HASH": value})


if __name__ == "__main__":
    sys.exit(unittest.main())
