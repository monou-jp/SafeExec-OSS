import unittest
import os
import sys
import json
import logging
from index import app, load_config, DEFAULT_CONFIG

class TestSafeExec(unittest.TestCase):
    def setUp(self):
        # テスト用の設定ファイルを作成
        self.test_config_file = "test_config.json"
        self.test_config = {
            "PASSWORD": "testpass",
            "ALLOWED_COMMANDS": {
                "echo test": "echo test"
            },
            "CGI_MODE": False,
            "LOG_FILE": "test_command_runner.log"
        }
        with open(self.test_config_file, "w", encoding="utf-8") as f:
            json.dump(self.test_config, f)

    def tearDown(self):
        # テスト用ファイルを削除
        if os.path.exists(self.test_config_file):
            os.remove(self.test_config_file)
        if os.path.exists("test_command_runner.log"):
            os.remove("test_command_runner.log")
        if os.path.exists("demo.flag"):
            os.remove("demo.flag")

    def test_load_config_default(self):
        # 設定ファイルがない場合の挙動
        if os.path.exists("config.json"):
            os.rename("config.json", "config.json.bak")
        
        try:
            config = load_config()
            self.assertEqual(config, DEFAULT_CONFIG)
        finally:
            if os.path.exists("config.json.bak"):
                os.rename("config.json.bak", "config.json")

    def test_auth_logic(self):
        # 認証ロジックのテスト
        from bottle import request, response
        
        # モックは使わずに、Bottleの内部動作を考慮したテストを試みる
        # 実際には boddle などのライブラリを使うのが一般的だが、
        # ここでは index.py の関数を直接呼べるか試す
        import index
        original_password = index.PASSWORD
        index.PASSWORD = "testpass"
        
        try:
            # クッキーが設定されていない場合
            # request を直接操作するのは難しいため、
            # アプリケーションレベルのテストを検討する
            pass
        finally:
            index.PASSWORD = original_password

    def test_app_routing(self):
        # ルーティングが定義されているか確認
        routes = [r.rule for r in app.routes]
        self.assertIn("/", routes)
        self.assertIn("/envinfo", routes)
        self.assertIn("/login", routes)
        self.assertIn("/logout", routes)

    def test_login_page(self):
        # ログインページのGETリクエスト
        environ = {
            'PATH_INFO': '/login', 
            'REQUEST_METHOD': 'GET',
            'wsgi.errors': sys.stderr
        }
        def start_response(status, headers, exc_info=None):
            return None
        body = app(environ, start_response)
        self.assertIn(b'<title>SafeExec - \xe3\x83\xad\xe3\x82\xb0\xe3\x82\xa4\xe3\x83\xb3</title>', body[0])

    def test_unauthenticated_redirect(self):
        # 未認証時のトップページアクセス
        environ = {
            'PATH_INFO': '/', 
            'REQUEST_METHOD': 'GET',
            'wsgi.errors': sys.stderr
        }
        def start_response(status, headers, exc_info=None):
            self.assertEqual(status, '302 Found')
            self.assertTrue(any(h[0].lower() == 'location' and h[1].endswith('/login') for h in headers))
            return None
        app(environ, start_response)

    def test_login_success(self):
        # ログイン成功のテスト
        import index
        # index.PASSWORD は adminpass (default)
        from urllib.parse import urlencode
        data = urlencode({'password': 'adminpass'}).encode('utf-8')
        environ = {
            'PATH_INFO': '/login', 
            'REQUEST_METHOD': 'POST',
            'CONTENT_TYPE': 'application/x-www-form-urlencoded',
            'CONTENT_LENGTH': str(len(data)),
            'wsgi.input': sys.stdin.buffer, # Placeholder
            'wsgi.errors': sys.stderr
        }
        # wsgiref.util.setup_testing_defaults みたいなことが必要かも
        from io import BytesIO
        environ['wsgi.input'] = BytesIO(data)
        
        def start_response(status, headers, exc_info=None):
            self.assertEqual(status, '302 Found')
            # Set-Cookie があるか確認
            self.assertTrue(any(h[0].lower() == 'set-cookie' and 'auth=adminpass' in h[1] for h in headers))
            return None
        app(environ, start_response)

    def test_command_execution_auth(self):
        # 認証済みでのコマンド実行
        from urllib.parse import urlencode
        # index.py の ALLOWED_COMMANDS にあるものを選択
        import index
        cmd_key = list(index.ALLOWED_COMMANDS.keys())[0]
        data = urlencode({'command': cmd_key}).encode('utf-8')
        environ = {
            'PATH_INFO': '/', 
            'REQUEST_METHOD': 'POST',
            'CONTENT_TYPE': 'application/x-www-form-urlencoded',
            'CONTENT_LENGTH': str(len(data)),
            'HTTP_COOKIE': 'auth=adminpass',
            'wsgi.input': sys.stdin.buffer,
            'wsgi.errors': sys.stderr
        }
        from io import BytesIO
        environ['wsgi.input'] = BytesIO(data)
        
        def start_response(status, headers, exc_info=None):
            self.assertEqual(status, '200 OK')
            return None
        body = app(environ, start_response)
        # 「実行結果:」が含まれているか
        self.assertIn('実行結果:'.encode('utf-8'), body[0])

    def test_envinfo_page(self):
        # 環境情報ページの表示
        environ = {
            'PATH_INFO': '/envinfo', 
            'REQUEST_METHOD': 'GET',
            'HTTP_COOKIE': 'auth=adminpass',
            'wsgi.errors': sys.stderr
        }
        def start_response(status, headers, exc_info=None):
            self.assertEqual(status, '200 OK')
            return None
        body = app(environ, start_response)
        self.assertIn('環境情報'.encode('utf-8'), body[0])

    def test_logging(self):
        # ロギングが正しく行われるか
        import index
        log_file = "test_run.log"
        if os.path.exists(log_file):
            os.remove(log_file)
            
        # ログハンドラを一時的に追加
        logger = logging.getLogger("SafeExec")
        handler = logging.FileHandler(log_file, encoding='utf-8')
        logger.addHandler(handler)
        
        try:
            # ログイン試行（失敗）でログが出るか確認
            from urllib.parse import urlencode
            data = urlencode({'password': 'wrong'}).encode('utf-8')
            environ = {
                'PATH_INFO': '/login', 
                'REQUEST_METHOD': 'POST',
                'CONTENT_TYPE': 'application/x-www-form-urlencoded',
                'CONTENT_LENGTH': str(len(data)),
                'wsgi.input': sys.stdin.buffer,
                'wsgi.errors': sys.stderr
            }
            from io import BytesIO
            environ['wsgi.input'] = BytesIO(data)
            
            app(environ, lambda s, h, e=None: None)
            
            handler.flush()
            with open(log_file, "r", encoding="utf-8") as f:
                content = f.read()
                self.assertIn("Failed login attempt", content)
        finally:
            logger.removeHandler(handler)
            handler.close()
            if os.path.exists(log_file):
                os.remove(log_file)

if __name__ == '__main__':
    unittest.main()
