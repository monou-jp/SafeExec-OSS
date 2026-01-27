#!/usr/local/bin/python3.7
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

import subprocess
import os
import sys
import datetime
import jinja2
import platform
import socket
import getpass
import json
import logging
from bottle import Bottle, request, redirect, response, html_escape, run

# ==== 設定の読み込み ====
CONFIG_FILE = "config.json"
DEFAULT_CONFIG = {
    "PASSWORD": "adminpass",
    "ALLOWED_COMMANDS": {
        "./index.cgi": "./index.cgi",
        "ls -a": "ls -a",
    },
    "CGI_MODE": True,
    "LOG_FILE": "command_runner.log"
}

def load_config():
    if os.path.exists(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            # 起動時の標準エラー出力へ
            sys.stderr.write(f"Error loading config: {e}\n")
    return DEFAULT_CONFIG

config = load_config()
PASSWORD = config.get("PASSWORD", DEFAULT_CONFIG["PASSWORD"])
ALLOWED_COMMANDS = config.get("ALLOWED_COMMANDS", DEFAULT_CONFIG["ALLOWED_COMMANDS"])
CGI_MODE = config.get("CGI_MODE", DEFAULT_CONFIG["CGI_MODE"])
LOG_FILE = config.get("LOG_FILE", DEFAULT_CONFIG["LOG_FILE"])

# ==== ロギング設定 ====
logger = logging.getLogger("SafeExec")
logger.setLevel(logging.INFO)
formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')

# ファイル出力ハンドラ
try:
    file_handler = logging.FileHandler(LOG_FILE, encoding='utf-8')
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
except Exception as e:
    # ログファイルに書き込めない場合は標準エラー出力に出力
    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)
    logger.error(f"Failed to initialize file logging: {e}")

# ======================

app = Bottle()

# ==== テンプレート ====
# Jinja2環境設定
jinja_env = jinja2.Environment(
    autoescape=True,
    trim_blocks=True,
    lstrip_blocks=True
)

# ベーステンプレート
BASE_TEMPLATE = """
<!DOCTYPE html>
<html lang="ja">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SafeExec - {{ title }}</title>
    <!-- Bootstrap 5 CSS -->
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0-alpha1/dist/css/bootstrap.min.css" rel="stylesheet">
    <!-- Bootstrap Icons -->
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.10.0/font/bootstrap-icons.css">
    <style>
        body {
            padding-top: 2rem;
            padding-bottom: 2rem;
            background-color: #f8f9fa;
        }
        .header {
            margin-bottom: 2rem;
            padding-bottom: 1rem;
            border-bottom: 1px solid #dee2e6;
        }
        .footer {
            margin-top: 3rem;
            padding-top: 1.5rem;
            border-top: 1px solid #dee2e6;
            color: #6c757d;
            text-align: center;
        }
        .nav-link {
            color: #495057;
            font-weight: 500;
        }
        .nav-link:hover {
            color: #0d6efd;
        }
        .card {
            border: none;
            box-shadow: 0 0.125rem 0.25rem rgba(0, 0, 0, 0.075);
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header d-flex flex-wrap justify-content-between align-items-center">
            <h1 class="h3 mb-0 text-primary"><i class="bi bi-shield-lock-fill me-2"></i>SafeExec</h1>
            {% if authenticated %}
            <nav class="nav">
                <a class="nav-link" href="/"><i class="bi bi-terminal me-1"></i>コマンド実行</a>
                <a class="nav-link" href="/envinfo"><i class="bi bi-info-circle me-1"></i>環境情報</a>
                <a class="nav-link text-danger" href="/logout"><i class="bi bi-box-arrow-right me-1"></i>ログアウト</a>
            </nav>
            {% endif %}
        </div>
        
        <main>
            <h2 class="h4 mb-4 text-secondary">{{ title }}</h2>
            {{ content|safe }}
        </main>
        
        <div class="footer">
            <p>SafeExec &copy; {{ current_year }} 門王 (<a href="https://monou.jp" target="_blank" class="text-secondary">https://monou.jp</a>) | <a href="https://www.gnu.org/licenses/agpl-3.0.html" target="_blank" class="text-secondary text-decoration-none">GNU AGPLv3</a></p>
        </div>
    </div>
    
    <!-- Bootstrap 5 JS Bundle with Popper -->
    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0-alpha1/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
"""

# インデックスページ（コマンド実行）
INDEX_TEMPLATE = """
<div class="card mb-4">
    <div class="card-body">
        <form method="post" class="mb-3" id="execForm">
            <div class="mb-3">
                <label for="command" class="form-label">実行するコマンドを選択:</label>
                <select name="command" id="command" class="form-select">
                    {% for key in commands %}
                        <option value="{{ key }}">{{ key }}</option>
                    {% endfor %}
                </select>
            </div>
            <button type="submit" class="btn btn-primary" id="execBtn">
                <span id="btnText">実行</span>
                <span id="btnSpinner" class="spinner-border spinner-border-sm d-none" role="status" aria-hidden="true"></span>
            </button>
        </form>
    </div>
</div>

<script>
document.getElementById('execForm').onsubmit = function() {
    document.getElementById('execBtn').disabled = true;
    document.getElementById('btnText').innerText = '実行中...';
    document.getElementById('btnSpinner').classList.remove('d-none');
};
</script>

{% if output %}
    <div class="card">
        <div class="card-header d-flex justify-content-between align-items-center">
            <h3 class="card-title mb-0">実行結果:</h3>
            <button class="btn btn-sm btn-outline-secondary" onclick="copyOutput()">コピー</button>
        </div>
        <div class="card-body">
            <pre class="bg-light p-3 rounded" id="outputContent">{{ output }}</pre>
        </div>
    </div>
    <script>
    function copyOutput() {
        var content = document.getElementById('outputContent').innerText;
        navigator.clipboard.writeText(content).then(function() {
            alert('コピーしました');
        });
    }
    </script>
{% endif %}
"""

# 環境情報ページ
ENVINFO_TEMPLATE = """
<div class="accordion" id="envAccordion">
    {% for lang, details in info.items() %}
    <div class="accordion-item">
        <h2 class="accordion-header" id="heading{{ lang }}">
            <button class="accordion-button {% if not loop.first %}collapsed{% endif %}" type="button" 
                    data-bs-toggle="collapse" data-bs-target="#collapse{{ lang }}" 
                    aria-expanded="{% if loop.first %}true{% else %}false{% endif %}" 
                    aria-controls="collapse{{ lang }}">
                {{ lang }}
            </button>
        </h2>
        <div id="collapse{{ lang }}" class="accordion-collapse collapse {% if loop.first %}show{% endif %}" 
             aria-labelledby="heading{{ lang }}" data-bs-parent="#envAccordion">
            <div class="accordion-body">
                {% for k, v in details.items() %}
                <div class="mb-3">
                    <h5>{{ k }}</h5>
                    <pre class="bg-light p-2 rounded">{{ v }}</pre>
                </div>
                {% endfor %}
            </div>
        </div>
    </div>
    {% endfor %}
</div>
"""


# ログインページ
LOGIN_TEMPLATE = """
<div class="row justify-content-center">
    <div class="col-md-6">
        <div class="card shadow-sm">
            <div class="card-header bg-primary text-white">
                <h4 class="mb-0">ログイン</h4>
            </div>
            <div class="card-body">
                <form method="post">
                    <div class="mb-3">
                        <label for="password" class="form-label">パスワード:</label>
                        <input type="password" class="form-control" id="password" name="password" placeholder="パスワードを入力" required autofocus>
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
# ==============

def render_template(template_str, **kwargs):
    """Jinja2テンプレートをレンダリングする"""
    template = jinja_env.from_string(template_str)
    return template.render(**kwargs)

def render_page(title, content_template, authenticated=True, **kwargs):
    """ベーステンプレートを使用してページをレンダリングする"""
    content = render_template(content_template, **kwargs)
    return render_template(
        BASE_TEMPLATE, 
        title=title, 
        content=content, 
        authenticated=authenticated,
        current_year=datetime.datetime.now().year
    )

def check_auth():
    return request.get_cookie("auth") == PASSWORD


@app.route("/", method=["GET", "POST"])
def index():
    if not check_auth():
        return redirect("/login")

    output = ""
    if request.method == "POST":
        cmd_key = request.forms.get("command")
        if cmd_key in ALLOWED_COMMANDS:
            try:
                # コマンド実行のログ
                logger.info(f"Command execution requested: {cmd_key} (IP: {request.remote_addr})")
                
                # コマンド実行
                result = subprocess.run(
                    ALLOWED_COMMANDS[cmd_key],
                    shell=True,
                    capture_output=True,
                    text=True,
                    errors='replace'
                )

                # 出力を取得して表示用に処理
                stdout = result.stdout if result.stdout else ""
                stderr = result.stderr if result.stderr else ""

                # 出力がない場合のメッセージを追加
                if not stdout and not stderr:
                    output = "コマンドは正常に実行されましたが、出力はありませんでした。"
                else:
                    output = stdout + stderr
                
                logger.info(f"Command executed successfully: {cmd_key}")
            except Exception as e:
                output = f"コマンド実行エラー: {e}"
                logger.error(f"Command execution failed: {cmd_key}, Error: {e}")
        else:
            logger.warning(f"Unauthorized command attempted: {cmd_key} (IP: {request.remote_addr})")

    return render_page(
        "コマンド実行ツール",
        INDEX_TEMPLATE,
        commands=ALLOWED_COMMANDS.keys(),
        output=output
    )

@app.route('/api/version')
def api_version():
    return {
        "version": "1.2.1",
        "system": "SafeExec-OSS",
        "status": "OK"
    }

@app.route("/envinfo")
def envinfo():
    if not check_auth():
        return redirect("/login")

    info = {}
    # デモモードかどうかを確認
    is_demo_mode = os.path.exists("demo.flag")
    # Windows環境かどうかを確認
    is_windows = os.name == 'nt'
    which_cmd = "where" if is_windows else "which"
    
    # システム情報
    try:
        # OS情報
        os_info = {
            "名前": platform.system(),
            "バージョン": platform.version(),
            "リリース": platform.release(),
            "アーキテクチャ": platform.machine(),
            "プロセッサ": platform.processor()
        }
        
        # ユーザー情報
        if is_demo_mode:
            user_info = {
                "ユーザー名": "demo_user",
                "カレントディレクトリ": "/home/demo_user/app",
                "ホスト名": "demo-server"
            }
        else:
            user_info = {
                "ユーザー名": getpass.getuser(),
                "カレントディレクトリ": os.getcwd(),
                "ホスト名": socket.gethostname()
            }
        
        # ネットワーク情報
        if is_demo_mode:
            network_info = {
                "IPアドレス": "192.168.1.100"
            }
        else:
            try:
                ip_address = socket.gethostbyname(socket.gethostname())
            except:
                ip_address = "取得できません"
                
            network_info = {
                "IPアドレス": ip_address
            }
        
        # 時間情報
        now = datetime.datetime.now()
        time_info = {
            "現在時刻": now.strftime("%Y-%m-%d %H:%M:%S"),
            "タイムゾーン": str(datetime.datetime.now().astimezone().tzinfo)
        }
        
        # ディスク情報
        if is_windows:
            disk_cmd = "wmic logicaldisk get caption,size,freespace"
        else:
            disk_cmd = "df -h"
        disk_info_output = subprocess.run(disk_cmd, shell=True, capture_output=True, text=True, errors='replace').stdout
        
        # メモリ情報
        if is_windows:
            mem_cmd = "wmic OS get FreePhysicalMemory,TotalVisibleMemorySize /Value"
        else:
            mem_cmd = "free -h"
        mem_info_output = subprocess.run(mem_cmd, shell=True, capture_output=True, text=True, errors='replace').stdout
        
        # システム情報をまとめる
        system_info = {
            "OS情報": "\n".join([f"{k}: {v}" for k, v in os_info.items()]),
            "ユーザー情報": "\n".join([f"{k}: {v}" for k, v in user_info.items()]),
            "ネットワーク情報": "\n".join([f"{k}: {v}" for k, v in network_info.items()]),
            "時間情報": "\n".join([f"{k}: {v}" for k, v in time_info.items()]),
            "ディスク情報": disk_info_output.strip(),
            "メモリ情報": mem_info_output.strip()
        }
        
        # デモモードの場合は通知を追加
        if is_demo_mode:
            system_info["デモモード通知"] = "※デモモード有効: ユーザー情報とネットワーク情報はダミーデータです。"
            
        info["システム情報"] = system_info
    except Exception as e:
        info["システム情報"] = {
            "エラー": f"システム情報の取得に失敗しました: {str(e)}"
        }
    
    # Python情報
    try:
        python_cmd = "python" if is_windows else "python3"
        python_version = subprocess.run(f"{python_cmd} --version", shell=True, capture_output=True, text=True, errors='replace').stdout
        python_packages = subprocess.run("pip list", shell=True, capture_output=True, text=True, errors='replace').stdout
        info["Python"] = {
            "version": python_version.strip(),
            "executable": sys.executable,
            "packages": python_packages.strip()
        }
    except Exception:
        info["Python"] = {
            "version": sys.version,
            "executable": sys.executable,
            "packages": "pip listの実行に失敗しました"
        }

    # PHP情報
    try:
        php_version = subprocess.run("php --version", shell=True, capture_output=True, text=True, errors='replace').stdout
        php_path = subprocess.run(f"{which_cmd} php", shell=True, capture_output=True, text=True, errors='replace').stdout
        php_packages = subprocess.run("composer show", shell=True, capture_output=True, text=True, errors='replace').stdout
        info["PHP"] = {
            "version": php_version.strip(),
            "path": php_path.strip(),
            "packages": php_packages.strip() if php_packages.strip() else "No packages found or composer not installed"
        }
    except Exception:
        info["PHP"] = {
            "version": "PHP not available",
            "path": "N/A",
            "packages": "N/A"
        }

    # Perl情報
    try:
        perl_version = subprocess.run("perl -v", shell=True, capture_output=True, text=True, errors='replace').stdout
        perl_path = subprocess.run(f"{which_cmd} perl", shell=True, capture_output=True, text=True, errors='replace').stdout
        perl_packages = subprocess.run("cpanm --info --installed", shell=True, capture_output=True, text=True, errors='replace').stdout
        info["Perl"] = {
            "version": perl_version.strip(),
            "path": perl_path.strip(),
            "packages": perl_packages.strip() if perl_packages.strip() else "No packages found or cpanm not installed"
        }
    except Exception:
        info["Perl"] = {
            "version": "Perl not available",
            "path": "N/A",
            "packages": "N/A"
        }
        
    # Ruby情報
    try:
        ruby_version = subprocess.run("ruby -v", shell=True, capture_output=True, text=True, errors='replace').stdout
        ruby_path = subprocess.run(f"{which_cmd} ruby", shell=True, capture_output=True, text=True, errors='replace').stdout
        ruby_packages = subprocess.run("gem list", shell=True, capture_output=True, text=True, errors='replace').stdout
        info["Ruby"] = {
            "version": ruby_version.strip(),
            "path": ruby_path.strip(),
            "packages": ruby_packages.strip() if ruby_packages.strip() else "No packages found or gem not installed"
        }
    except Exception:
        info["Ruby"] = {
            "version": "Ruby not available",
            "path": "N/A",
            "packages": "N/A"
        }
        
    # Node.js情報
    try:
        node_version = subprocess.run("node -v", shell=True, capture_output=True, text=True, errors='replace').stdout
        node_path = subprocess.run(f"{which_cmd} node", shell=True, capture_output=True, text=True, errors='replace').stdout
        node_packages = subprocess.run("npm list -g", shell=True, capture_output=True, text=True, errors='replace').stdout
        info["Node.js"] = {
            "version": node_version.strip(),
            "path": node_path.strip(),
            "packages": node_packages.strip() if node_packages.strip() else "No packages found or npm not installed"
        }
    except Exception:
        info["Node.js"] = {
            "version": "Node.js not available",
            "path": "N/A",
            "packages": "N/A"
        }

    return render_page("環境情報", ENVINFO_TEMPLATE, info=info)



@app.route("/login", method=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        password = request.forms.decode().get("password")
        if password == PASSWORD:
            response.set_cookie("auth", PASSWORD, path="/")
            logger.info(f"Successful login (IP: {request.remote_addr})")
            return redirect("/")
        else:
            error = "パスワードが違います"
            logger.warning(f"Failed login attempt (IP: {request.remote_addr})")
    
    return render_page(
        "ログイン", 
        LOGIN_TEMPLATE, 
        authenticated=False, 
        error=error
    )

@app.route("/logout")
def logout():
    response.delete_cookie("auth")
    return redirect("/login")

# CGIエントリポイント
if __name__ == "__main__":
    if CGI_MODE:
        run(app=app, server="cgi")
    else:
        run(app=app, host="localhost", port=8082, debug=True, reloader=True)
