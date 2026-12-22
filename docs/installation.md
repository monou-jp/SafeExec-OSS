# インストールと初期設定

手元の PC やサーバーで SafeExec を動かし、最初のコマンドを実行するまでの手順です。
本番環境に置く場合は、この手順で動作を確認したあと [本番環境への配置](deployment.md) に進んでください。

## 動作環境

| 項目 | 要件 |
| --- | --- |
| OS | Linux / macOS / Windows |
| Python | 3.8 以上 |
| 依存パッケージ | [Bottle](https://bottlepy.org/) 0.13 以上、[Jinja2](https://jinja.palletsprojects.com/) 3.0 以上 |
| ブラウザ | 最近の Chrome / Edge / Firefox / Safari（画面に必要な CSS / JavaScript は本体に内蔵しているため、インターネットに接続できない環境でも使えます） |

## 1. ダウンロード

```bash
git clone https://github.com/monou-jp/SafeExec-OSS.git
cd SafeExec-OSS
```

Git を使わない場合は、[Releases](https://github.com/monou-jp/SafeExec-OSS/releases) または GitHub の「Code → Download ZIP」からダウンロードして展開してください。

## 2. 依存パッケージのインストール

仮想環境を使うと、システムの Python に影響を与えずにすみます。

```bash
python3 -m venv .venv
. .venv/bin/activate              # Windows (PowerShell): .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## 3. 設定ファイルの作成

ひな形をコピーして `config.json` を作ります。

```bash
cp config.example.json config.json        # Windows: copy config.example.json config.json
```

### パスワードの設定

次のコマンドを実行し、ログインに使うパスワード（8 文字以上）を 2 回入力します。

```bash
python index.py --hash-password
```

`pbkdf2_sha256$600000$...` で始まる文字列が表示されるので、`config.json` の `PASSWORD_HASH` に貼り付けます。

```json
{
    "PASSWORD_HASH": "pbkdf2_sha256$600000$7Jx0...$Qm9v...",
    ...
}
```

> [!IMPORTANT]
> パスワードを設定しないと SafeExec は起動しません。また、`adminpass` などのよく知られたパスワードや 8 文字未満のパスワードは拒否されます。

### 実行を許可するコマンドの設定

`ALLOWED_COMMANDS` に「画面に表示する名前」と「実行するコマンド」の組を書きます。

```json
"ALLOWED_COMMANDS": {
    "日付を表示": "date",
    "ディスク使用量": ["df", "-h"]
}
```

Windows で試す場合は、たとえば次のようにします。

```json
"ALLOWED_COMMANDS": {
    "ディレクトリ一覧": "dir",
    "IP 設定": "ipconfig",
    "Python のバージョン": ["python", "--version"]
}
```

書き方の詳細は [設定リファレンス](configuration.md#コマンドの書き方) を参照してください。

### 設定の確認

```bash
python index.py --check-config
```

`OK:` と表示されれば設定は正しく読み込めています。問題がある場合は `NG:` の後に理由が表示されます。

## 4. 起動

```bash
python index.py
```

```
SafeExec v1.3.0 を起動しました: http://127.0.0.1:8082/ (Ctrl+C で終了)
```

ブラウザで <http://127.0.0.1:8082/> を開き、手順 3 で決めたパスワードでログインします。
コマンド一覧の「実行」を押すと、画面右側（スマートフォンでは下側）に出力・終了コード・実行時間が表示されます。
結果はページを移動しなくても履歴として残るので、複数のコマンドの結果を見比べられます。

![コマンド実行画面](asset/img/ss_dashboard.png)

待ち受けアドレスやポートは、設定ファイルの `HOST` / `PORT` か、起動時のオプションで変更できます。

```bash
python index.py --port 9000
python index.py --config /etc/safeexec/config.json
```

> [!WARNING]
> `--host 0.0.0.0` で起動すると、同じネットワーク上のほかの PC からアクセスできるようになりますが、通信は暗号化されません。
> ネットワーク越しに使う場合は [本番環境への配置](deployment.md) の手順で HTTPS を設定してください。

## コマンドラインオプション

| オプション | 説明 |
| --- | --- |
| `-c`, `--config PATH` | 設定ファイルのパス。省略時は環境変数 `SAFEEXEC_CONFIG`、それもなければ `index.py` と同じディレクトリの `config.json` |
| `--host HOST` | 待ち受けアドレス（設定ファイルの `HOST` より優先） |
| `--port PORT` | 待ち受けポート（設定ファイルの `PORT` より優先） |
| `--cgi` | CGI として 1 リクエストを処理する（通常は自動判定されるため不要） |
| `--hash-password` | `PASSWORD_HASH` に設定する文字列を生成する |
| `--check-config` | 設定ファイルを検証して終了する |
| `--version` | バージョンを表示する |

## うまく動かないとき

| 症状 | 確認すること |
| --- | --- |
| `設定エラー: 設定ファイル ... が見つかりません` | `config.json` を作成したか、`--config` のパスが正しいか |
| `PASSWORD_HASH (推奨) または PASSWORD が設定されていません` | `PASSWORD_HASH` に `--hash-password` の出力を貼り付けたか |
| ブラウザに「設定エラー」と表示される | `python index.py --check-config` を実行して理由を確認する |
| ログインできない・「一時的にログインを制限しています」 | パスワードを 5 回間違えると 15 分間ロックされます。待つか、`safeexec_lockout.json` を削除してください |
| コマンドの出力が文字化けする | `OUTPUT_ENCODING` に `cp932` などを指定する（[設定リファレンス](configuration.md)） |
| `Address already in use` / ポートが使えない | 別のポートを `--port` で指定する |

## 次のステップ

- [設定リファレンス](configuration.md) — タイムアウト、作業ディレクトリ、ログなどの設定
- [本番環境への配置](deployment.md) — systemd + nginx、Apache CGI、WSGI
- [セキュリティ](../SECURITY.md) — 運用時の注意点
