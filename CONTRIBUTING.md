# コントリビュートガイド

SafeExec への Issue や Pull Request を歓迎します。

## 不具合の報告・機能の提案

- [Issues](https://github.com/monou-jp/SafeExec-OSS/issues) から登録してください
- 不具合の場合は、SafeExec のバージョン (`python index.py --version`)、OS、Python のバージョン、動作形態（内蔵サーバー / CGI / WSGI）、再現手順を書いてください
- **脆弱性は Issue に書かないでください。** [SECURITY.md](SECURITY.md) の手順で非公開で報告してください
- 設定ファイルやログを貼り付ける場合は、パスワードハッシュや IP アドレスを伏せてください

## 開発環境

```bash
git clone https://github.com/monou-jp/SafeExec-OSS.git
cd SafeExec-OSS
python3 -m venv .venv
. .venv/bin/activate          # Windows: .venv\Scripts\activate
python -m pip install -r requirements.txt
```

## テスト

```bash
python -m unittest discover -s tests -v
```

テストは一時ディレクトリに設定ファイルとログを作るため、手元の `config.json` には影響しません。
GitHub Actions で Linux / Windows / macOS と複数の Python バージョンでテストが実行されます。

## Pull Request の方針

- 1 つの Pull Request では 1 つの変更に絞ってください
- 機能の追加や不具合の修正には、テストを追加してください
- 利用者に見える変更は `CHANGELOG.md` の先頭に追記してください
- CGI でファイル 1 つを置くだけで使えるよう、本体は `index.py` の単一ファイルのまま保ち、依存パッケージ（Bottle / Jinja2）を増やさない方針です
- 画面の CSS / JavaScript も `index.py` に内蔵しています。外部の CDN やフォントを読み込まないでください（CSP で拒否されます）。インラインの `<script>` / `<style>` には `nonce` 属性が必要です
- JavaScript は、無効な環境でもフォーム送信でコマンドを実行できる状態を保ってください
- Python 3.8 で動く書き方にしてください（`match` 文や `X | Y` 型表記などは使わない）
- 画面の文言は日本語です

## ライセンス

コントリビュートいただいたコードは、本プロジェクトと同じ [AGPL-3.0](LICENSE) で公開されます。
本プロジェクトは AGPL 以外の商用ライセンスでも提供しているため、大きな変更をいただく場合は、権利の扱いについて事前にご相談させていただくことがあります。
