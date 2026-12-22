import unittest
from unittest import mock

from helpers import AppTestCase, index


def fake_probe(args, timeout=5):
    return None


@mock.patch.object(index, "_probe_python_packages", lambda: "pip 0.0")
@mock.patch.object(index, "_probe", fake_probe)
class EnvinfoTest(AppTestCase):
    def setUp(self):
        super().setUp()
        self.login()

    def test_envinfo_page(self):
        res = self.request("/envinfo")
        self.assertEqual(res.status_code, 200)
        self.assertIn("環境情報", res.text)
        self.assertIn("システム情報", res.text)
        # アコーディオンの ID に "." などが入らないこと (Node.js が開けない不具合の修正)
        self.assertNotIn('id="collapseNode.js"', res.text)
        self.assertIn('data-bs-target="#collapse1"', res.text)

    def test_demo_mode_masks_user_info(self):
        self.settings.demo_mode = True
        res = self.request("/envinfo")
        self.assertIn("demo_user", res.text)
        self.assertIn("192.168.1.100", res.text)
        self.assertIn("デモモード", res.text)

    def test_envinfo_can_be_disabled(self):
        self.settings.enable_envinfo = False
        res = self.request("/envinfo")
        self.assertEqual(res.status_code, 404)
        self.assertNotIn("システム情報", res.text)
        self.assertNotIn('/envinfo"', self.request("/").text)


if __name__ == "__main__":
    unittest.main()
