# 本番環境への配置

SafeExec をサーバーに置いて継続的に使うための手順です。次の 3 つの方法があります。

| 方法 | 向いている環境 |
| --- | --- |
| [A. systemd + nginx（推奨）](#a-systemd--nginx推奨) | root 権限のある Linux サーバー（VPS など） |
| [B. Apache CGI](#b-apache-cgi) | レンタルサーバーなど、CGI しか使えない環境 |
| [C. WSGI サーバー](#c-wsgi-サーバー) | gunicorn や mod_wsgi を使いたい場合 |

どの方法でも、事前に [インストールと初期設定](installation.md) の手順で動作を確認しておいてください。
サンプルの設定ファイルは [`deploy/`](../deploy) ディレクトリにあります。

---

## A. systemd + nginx（推奨）

SafeExec を専用ユーザーで常駐させ、nginx を HTTPS のリバースプロキシとして前段に置く構成です。

```
ブラウザ ──HTTPS──> nginx (443) ──HTTP──> SafeExec (127.0.0.1:8082)
```

### 1. 専用ユーザーとディレクトリの作成

```bash
sudo useradd --system --home-dir /opt/safeexec --shell /usr/sbin/nologin safeexec
sudo git clone https://github.com/monou-jp/SafeExec-OSS.git /opt/safeexec
sudo python3 -m venv /opt/safeexec/.venv
sudo /opt/safeexec/.venv/bin/pip install -r /opt/safeexec/requirements.txt

# 設定ファイルはプログラムと分けて /etc に置く
sudo mkdir -p /etc/safeexec
sudo cp /opt/safeexec/config.example.json /etc/safeexec/config.json
sudo chown -R root:safeexec /etc/safeexec
sudo chmod 750 /etc/safeexec
sudo chmod 640 /etc/safeexec/config.json
```

プログラム本体 (`/opt/safeexec`) は root の所有のままにし、`safeexec` ユーザーが書き換えられないようにします。

### 2. 設定

```bash
/opt/safeexec/.venv/bin/python /opt/safeexec/index.py --hash-password
sudoedit /etc/safeexec/config.json
```

リバースプロキシの後ろで動かすため、次のように設定します。ログは systemd の journal に出すため `LOG_FILE` を空にし、ロック情報は systemd が用意する書き込み可能なディレクトリに置きます。

```json
{
    "PASSWORD_HASH": "pbkdf2_sha256$600000$...",
    "SECRET_KEY": "長いランダムな文字列",
    "ALLOWED_COMMANDS": { "...": "..." },
    "HOST": "127.0.0.1",
    "PORT": 8082,
    "LOG_FILE": "",
    "LOCKOUT_FILE": "/var/lib/safeexec/lockout.json",
    "TRUST_PROXY_HEADERS": true
}
```

```bash
sudo -u safeexec /opt/safeexec/.venv/bin/python /opt/safeexec/index.py --check-config -c /etc/safeexec/config.json
```

### 3. systemd に登録

```bash
sudo cp /opt/safeexec/deploy/systemd/safeexec.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now safeexec
sudo systemctl status safeexec
journalctl -u safeexec -f        # ログの確認
```

サンプルの [`safeexec.service`](../deploy/systemd/safeexec.service) では、`ProtectSystem` などで SafeExec が書き込める範囲を制限しています。
許可したコマンドがファイルを書き込む場合や `sudo` を使う場合は、ユニットファイル内のコメントを参考に調整してください。

### 4. nginx の設定

[`deploy/nginx/safeexec.conf`](../deploy/nginx/safeexec.conf) を参考に、サーバー名と証明書のパスを書き換えて配置します。証明書は [Let's Encrypt (certbot)](https://certbot.eff.org/) などで取得できます。

```bash
sudo cp /opt/safeexec/deploy/nginx/safeexec.conf /etc/nginx/conf.d/
sudoedit /etc/nginx/conf.d/safeexec.conf
sudo nginx -t && sudo systemctl reload nginx
```

`proxy_read_timeout` は、許可したコマンドの最長の `timeout` より長くしてください。

### 5. sudo が必要なコマンド

root 権限が必要なコマンドは、sudoers で対象を絞って許可します。

```bash
sudo visudo -f /etc/sudoers.d/safeexec
```

```
safeexec ALL=(root) NOPASSWD: /usr/bin/systemctl restart nginx, /usr/bin/systemctl status nginx --no-pager
```

```json
"nginx を再起動": ["sudo", "/usr/bin/systemctl", "restart", "nginx"]
```

> [!NOTE]
> サンプルのユニットファイルは `NoNewPrivileges=true` を設定しているため、そのままでは `sudo` が使えません。`sudo` を使う場合は、ユニットファイルのコメントに従ってこの行を削除してください。

### 更新

```bash
cd /opt/safeexec
sudo git pull
sudo .venv/bin/pip install -r requirements.txt
sudo systemctl restart safeexec
```

更新前に [CHANGELOG.md](../CHANGELOG.md) で設定の変更が必要かどうかを確認してください。

---

## B. Apache CGI

CGI 環境では、`index.py` がリクエストのたびに起動されます。`GATEWAY_INTERFACE` 環境変数で CGI を自動判定するので、`CGI_MODE` の設定は不要です。

### 1. 依存パッケージ

Web サーバーが CGI を実行するときの Python に Bottle と Jinja2 をインストールします。

```bash
python3 -m pip install --user -r requirements.txt
```

### 2. ファイルの配置

**設定ファイル・ログ・ロック情報はドキュメントルートの外に置いてください。** ドキュメントルート内に置くと、`https://example.com/safeexec/config.json` のような URL で読まれてしまうおそれがあります。

```
/home/user/
├── safeexec-data/            ← ドキュメントルートの外
│   ├── config.json
│   ├── safeexec.log          (自動作成)
│   └── safeexec_lockout.json (自動作成)
└── public_html/
    └── safeexec/
        ├── index.py
        └── .htaccess
```

```bash
chmod 755 public_html/safeexec/index.py
chmod 600 safeexec-data/config.json
```

`config.json` の相対パスは設定ファイルのディレクトリが基準になるため、`LOG_FILE` と `LOCKOUT_FILE` は既定のままで `safeexec-data/` に作られます。
CGI を実行するユーザーが `safeexec-data/` に書き込めることを確認してください。

### 3. .htaccess

[`deploy/apache/.htaccess`](../deploy/apache/.htaccess) をコピーし、`SAFEEXEC_CONFIG` のパスを書き換えます。

```apache
Options +ExecCGI
AddHandler cgi-script .py
DirectoryIndex index.py
SetEnv SAFEEXEC_CONFIG /home/user/safeexec-data/config.json
```

ブラウザで `https://example.com/safeexec/` を開くとログイン画面が表示されます。

### 注意

- **1 行目（shebang）**: `#!/usr/bin/env python3` で Python が見つからないサーバーでは、`#!/usr/local/bin/python3` のように Python の絶対パスに書き換えてください
- **改行コード**: `index.py` の改行コードは LF である必要があります（CRLF だと `No such file or directory` などのエラーになります）。このリポジトリは `.gitattributes` で LF に固定しています
- **拡張子**: `.py` を CGI として実行できないサーバーでは、`index.cgi` に名前を変えてください
- **HTTPS**: 必ず HTTPS でアクセスしてください。`COOKIE_SECURE` が `auto` なら、HTTPS のとき自動で `Secure` 属性が付きます
- **タイムアウト**: Web サーバー側の CGI タイムアウトより長いコマンドは途中で切断されます

---

## C. WSGI サーバー

`index.py` は WSGI アプリケーション `application` を提供しています。

### gunicorn

```bash
pip install gunicorn
SAFEEXEC_CONFIG=/etc/safeexec/config.json \
  gunicorn --chdir /opt/safeexec --bind 127.0.0.1:8082 --workers 2 --threads 4 --timeout 120 index:application
```

`--timeout` は、許可したコマンドの最長の `timeout` より長くしてください。前段には A と同様に HTTPS のリバースプロキシを置いてください。

### Apache mod_wsgi

mod_wsgi の `SetEnv` は `os.environ` に反映されないため、設定ファイルの場所を指定する小さな `.wsgi` ファイルを作ります。

```python
# /opt/safeexec/safeexec.wsgi
import os
import sys

os.environ["SAFEEXEC_CONFIG"] = "/etc/safeexec/config.json"
sys.path.insert(0, "/opt/safeexec")

from index import application  # noqa: E402,F401
```

```apache
WSGIDaemonProcess safeexec user=safeexec group=safeexec threads=4 python-home=/opt/safeexec/.venv
WSGIScriptAlias /safeexec /opt/safeexec/safeexec.wsgi process-group=safeexec application-group=%{GLOBAL}

<Directory /opt/safeexec>
    <Files safeexec.wsgi>
        Require all granted
    </Files>
</Directory>
```

---

## 動作確認チェックリスト

- [ ] `python index.py --check-config` が `OK` になる
- [ ] HTTPS でアクセスできる（HTTP は HTTPS にリダイレクトされる）
- [ ] `config.json` やログファイルにブラウザからアクセスできない（404 か 403 になる）
- [ ] 間違ったパスワードでログインできず、ログに `Failed login attempt` が記録される
- [ ] 許可したコマンドが期待どおりに実行できる
- [ ] SafeExec が root ではなく専用ユーザーで動いている
- [ ] 不要なら `ENABLE_ENVINFO` を `false` にした
