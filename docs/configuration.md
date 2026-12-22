# 設定リファレンス

SafeExec の設定は JSON ファイル（既定では `index.py` と同じディレクトリの `config.json`）に書きます。
ひな形は [`config.example.json`](../config.example.json) です。

## 設定ファイルの場所

次の順で探します。

1. 起動オプション `--config PATH`
2. 環境変数 `SAFEEXEC_CONFIG`
3. `index.py` と同じディレクトリの `config.json`

設定ファイル内の相対パス（`LOG_FILE`、`LOCKOUT_FILE`、コマンドの `cwd`）は、**設定ファイルのあるディレクトリ**を基準に解決されます。

設定ファイルが見つからない、JSON として読めない、必須項目がない、といった場合は SafeExec は起動しません（CGI / WSGI ではすべての画面で「設定エラー」を表示します）。
`python index.py --check-config` で事前に確認できます。

## 設定項目一覧

### 認証

| キー | 型 | 既定値 | 説明 |
| --- | --- | --- | --- |
| `PASSWORD_HASH` | 文字列 | `""` | ログインパスワードのハッシュ。`python index.py --hash-password` で生成します。**こちらを推奨します** |
| `PASSWORD` | 文字列 | `""` | 平文のパスワード（非推奨）。`PASSWORD_HASH` が空の場合のみ使います。8 文字以上で、`adminpass` などは使えません |
| `SECRET_KEY` | 文字列 | `""` | セッションの署名に使う追加の鍵。未設定でも動作しますが、長いランダムな文字列を設定するとより安全です。変更するとすべてのセッションが無効になります |
| `SESSION_LIFETIME` | 整数（秒） | `28800` | ログイン状態の有効期間（既定 8 時間） |
| `COOKIE_SECURE` | `"auto"` / `true` / `false` | `"auto"` | Cookie に `Secure` 属性を付けるか。`auto` は HTTPS でアクセスされたときだけ付けます |
| `LOGIN_MAX_ATTEMPTS` | 整数 | `5` | この回数ログインに失敗した IP アドレスを一時的にロックします。`0` で無効 |
| `LOGIN_LOCKOUT_SECONDS` | 整数（秒） | `900` | ロックの期間（失敗回数を数える期間） |
| `LOCKOUT_FILE` | 文字列 | `"safeexec_lockout.json"` | ログイン失敗の記録を保存するファイル。CGI ではリクエストごとにプロセスが変わるため、ファイルに保存します |
| `TRUST_PROXY_HEADERS` | 真偽値 | `false` | `X-Forwarded-For` / `X-Forwarded-Proto` ヘッダーを信用するか。**リバースプロキシの後ろに置き、プロキシがこれらのヘッダーを上書きする場合だけ** `true` にしてください。そうでないと IP アドレスを偽装されます |

パスワードやセッションの仕組みについては [SECURITY.md](../SECURITY.md) も参照してください。

### コマンド実行

| キー | 型 | 既定値 | 説明 |
| --- | --- | --- | --- |
| `ALLOWED_COMMANDS` | オブジェクト | `{}` | 実行を許可するコマンド。[書き方](#コマンドの書き方)を参照 |
| `COMMAND_TIMEOUT` | 整数（秒） | `60` | コマンドの制限時間の既定値。超えると子プロセスも含めて強制終了します |
| `MAX_OUTPUT_BYTES` | 整数（バイト） | `1048576` | 画面に表示する出力の上限（既定 1 MB）。超えた分は切り捨てます |
| `OUTPUT_ENCODING` | 文字列 | `""` | コマンド出力の文字コード。空の場合は UTF-8 として読み、だめならシステムの文字コード（日本語 Windows なら cp932）で読みます。文字化けする場合に `"cp932"` などを指定します |

### サーバー

| キー | 型 | 既定値 | 説明 |
| --- | --- | --- | --- |
| `HOST` | 文字列 | `"127.0.0.1"` | 内蔵サーバーの待ち受けアドレス。`"0.0.0.0"` にすると外部から接続できます |
| `PORT` | 整数 | `8082` | 内蔵サーバーのポート |
| `CGI_MODE` | 真偽値 | `false` | `true` にすると常に CGI として動きます。CGI 環境は自動判定されるため、通常は不要です |
| `DEBUG` | 真偽値 | `false` | エラー時に詳細（トレースバック）を画面に出し、アクセスログを表示します。**本番では必ず `false`** にしてください |

### ログ・表示

| キー | 型 | 既定値 | 説明 |
| --- | --- | --- | --- |
| `LOG_FILE` | 文字列 | `"safeexec.log"` | ログファイル。空文字列にすると標準エラー出力に出します（systemd の journal で見る場合など）。ファイルに書けない場合も標準エラー出力に切り替えて動作を続けます |
| `ENABLE_ENVINFO` | 真偽値 | `true` | 環境情報ページを表示するか。サーバーの情報を見せたくない場合は `false` |
| `DEMO_MODE` | 真偽値 | `false` | 環境情報ページのユーザー名・ホスト名・IP アドレスなどをダミーの値に置き換えます（公開デモ用）。設定ファイルと同じディレクトリに `demo.flag` ファイルを置いても有効になります |

不明なキーはエラーにはならず、警告をログに出して無視します（`--check-config` でも表示されます）。

## コマンドの書き方

`ALLOWED_COMMANDS` のキーは画面に表示する名前（日本語可）、値は次の 3 通りで書けます。

### 1. 文字列（シェル経由で実行）

```json
"ディスク使用量": "df -h",
"エラーログの末尾": "tail -n 100 /var/log/nginx/error.log | grep -v favicon"
```

Linux / macOS では `/bin/sh`、Windows では `cmd.exe` を通して実行されるため、パイプ (`|`) やリダイレクトが使えます。

### 2. 配列（シェルを経由せずに実行）

```json
"nginx を再起動": ["sudo", "systemctl", "restart", "nginx"]
```

先頭がプログラム、残りが引数です。シェルを経由しないため、引数に空白や記号が含まれても安全に扱えます。**パイプなどが不要なら、こちらの書き方を推奨します。**

### 3. オブジェクト（詳細設定）

```json
"バックアップ実行": {
    "command": ["/opt/scripts/backup.sh", "--full"],
    "description": "データベースとアップロードファイルをバックアップします（数分かかります）",
    "timeout": 600,
    "cwd": "/opt/scripts",
    "group": "メンテナンス",
    "confirm": "フルバックアップを開始します。数分かかります。実行しますか？"
}
```

| キー | 必須 | 説明 |
| --- | --- | --- |
| `command` | ✅ | 文字列または配列 |
| `description` | | コマンドを選んだときに画面に表示する説明 |
| `timeout` | | このコマンドだけの制限時間（秒）。省略時は `COMMAND_TIMEOUT` |
| `cwd` | | 作業ディレクトリ。相対パスは設定ファイルのディレクトリが基準 |
| `group` | | グループ名。同じグループ名のコマンドは画面上でまとめて表示されます。グループのないコマンドは先頭に表示されます |
| `confirm` | | `true` にすると、実行前に確認ダイアログを表示します。文字列を指定すると、その文章を確認メッセージとして表示します。再起動や削除など、取り消せない操作に付けてください |
| `shell` | | シェルを経由するか。省略時は `command` が文字列なら `true`、配列なら `false`。文字列で `false` を指定すると、空白で区切ってシェルを経由せずに実行します |

### 注意

- コマンドの標準出力と標準エラー出力はまとめて表示されます
- 画面にはコマンドの表示名・説明に加えて、実際に実行されるコマンドラインも表示されます。パスワードなどの秘密情報をコマンドの引数に直接書かないでください
- コマンドの標準入力は空です。パスワード入力などの対話を求めるコマンドは、すぐに終了するかタイムアウトします
- コマンドは SafeExec を動かしているユーザーの権限で実行されます
- `bash`、`python`、`sh -c` のように何でもできてしまうコマンドや、利用者が書き換えられるスクリプトを許可しないでください

## 完全な設定例

```json
{
    "PASSWORD_HASH": "pbkdf2_sha256$600000$...",
    "SECRET_KEY": "ここに長いランダムな文字列 (例: python -c \"import secrets; print(secrets.token_urlsafe(32))\")",
    "ALLOWED_COMMANDS": {
        "稼働時間": "uptime",
        "ディスク使用量": ["df", "-h"],
        "nginx の状態": {
            "command": ["systemctl", "status", "nginx", "--no-pager"],
            "group": "Web サーバー"
        },
        "nginx を再起動": {
            "command": ["sudo", "systemctl", "restart", "nginx"],
            "description": "Web サーバーを再起動します。数秒間アクセスできなくなります",
            "group": "Web サーバー",
            "confirm": true,
            "timeout": 30
        }
    },
    "HOST": "127.0.0.1",
    "PORT": 8082,
    "LOG_FILE": "/var/log/safeexec/safeexec.log",
    "LOCKOUT_FILE": "/var/lib/safeexec/lockout.json",
    "COMMAND_TIMEOUT": 60,
    "SESSION_LIFETIME": 3600,
    "TRUST_PROXY_HEADERS": true,
    "ENABLE_ENVINFO": false
}
```
