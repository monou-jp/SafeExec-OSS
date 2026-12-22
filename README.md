# SafeExec

[![tests](https://github.com/monou-jp/SafeExec-OSS/actions/workflows/tests.yml/badge.svg)](https://github.com/monou-jp/SafeExec-OSS/actions/workflows/tests.yml)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)

**SafeExec** は、管理者があらかじめ許可したコマンド**だけ**を Web ブラウザから実行できる、Python 製の軽量ツールです。
「SSH は渡したくないが、決まった操作（サービスの再起動、ログやディスク容量の確認、バックアップの実行など）だけは任せたい」という場面を想定しています。

[English README](README.en.md) | [プロジェクトサイト](https://monou-jp.github.io/SafeExec-OSS/)

![コマンド実行画面](docs/asset/img/ss_dashboard.png)

## 特徴

- **ホワイトリスト方式** — 設定ファイルに書いたコマンドしか実行できません。ブラウザから任意の文字列を送っても実行されません
- **わかりやすい画面** — コマンドごとに説明と実際のコマンドラインを表示。ページ遷移なしで実行でき、経過時間と結果の履歴を表示します。グループ分け・絞り込み検索・実行前の確認ダイアログ・ダークモード・スマートフォン表示に対応
- **単一ファイル** — 本体は `index.py` 1 つ。依存は Bottle と Jinja2 のみ。CSS / JavaScript も内蔵しているため、インターネットに出られないサーバーでも使えます
- **3 つの動かし方** — 内蔵サーバー / CGI (Apache など) / WSGI (gunicorn, mod_wsgi など)
- **安全寄りの初期設定** — ハッシュ化パスワード、署名付きセッション Cookie、CSRF 対策、ログイン試行回数制限、セキュリティヘッダー
- **実行結果の表示** — 成功 / 失敗 / タイムアウトを色分けし、終了コード・実行時間を表示。タイムアウトと出力サイズ上限あり、結果のワンクリックコピー
- **環境情報ページ** — OS・ディスク・メモリ、Python / PHP / Perl / Ruby / Node.js のバージョンを一覧表示（無効化可）
- **ログ記録** — ログイン、コマンド実行、拒否されたリクエストをファイルに記録

## クイックスタート

Python 3.8 以降が必要です。

```bash
git clone https://github.com/monou-jp/SafeExec-OSS.git
cd SafeExec-OSS
python3 -m pip install -r requirements.txt

# 1. 設定ファイルを作る
cp config.example.json config.json

# 2. パスワードのハッシュを作り、出力された文字列を config.json の "PASSWORD_HASH" に貼り付ける
python3 index.py --hash-password

# 3. 実行を許可するコマンドを config.json の "ALLOWED_COMMANDS" に書き、設定を確認する
python3 index.py --check-config

# 4. 起動
python3 index.py
```

ブラウザで <http://127.0.0.1:8082/> を開き、手順 2 で決めたパスワードでログインします。

> [!NOTE]
> Windows では `python3` を `python` に、`cp` を `copy` に読み替えてください。
> `config.example.json` のコマンド (`date`, `df -h` など) は Linux / macOS 向けです。Windows では `"ディレクトリ一覧": "dir"` などに書き換えてください。

## 設定の例

```json
{
    "PASSWORD_HASH": "pbkdf2_sha256$600000$....",
    "ALLOWED_COMMANDS": {
        "ディスク使用量": "df -h",
        "nginx を再起動": {
            "command": ["sudo", "systemctl", "restart", "nginx"],
            "description": "Web サーバーを再起動します",
            "group": "Web サーバー",
            "confirm": true,
            "timeout": 30
        }
    }
}
```

`"confirm": true` を付けたコマンドは、実行前に確認ダイアログが表示されます。

<p align="center"><img src="docs/asset/img/ss_confirm.png" alt="実行前の確認ダイアログ" width="640"></p>

すべての設定項目は [docs/configuration.md](docs/configuration.md) を参照してください。

## ドキュメント

| ドキュメント | 内容 |
| --- | --- |
| [インストールと初期設定](docs/installation.md) | 動作環境、インストール、最初のログインまで |
| [設定リファレンス](docs/configuration.md) | `config.json` の全項目、コマンドの書き方 |
| [本番環境への配置](docs/deployment.md) | systemd + nginx (HTTPS)、Apache CGI、WSGI |
| [セキュリティ](SECURITY.md) | セキュリティモデル、運用上の注意、脆弱性の報告方法 |
| [変更履歴](CHANGELOG.md) | バージョンごとの変更点（1.2 系からのアップグレード手順を含む） |
| [コントリビュート](CONTRIBUTING.md) | 開発環境、テストの実行方法 |

## 安全に使うために

SafeExec は「許可したコマンドを実行させる」ツールです。許可したコマンドそのものが危険であれば、SafeExec はそれを防げません。

- 許可するコマンドは必要最小限にし、引数を含めて固定してください（ユーザー入力を受け付ける機能はありません）
- SafeExec は専用の権限の低いユーザーで動かし、`sudo` が必要なら sudoers で対象コマンドだけを許可してください
- インターネットから使う場合は、必ず HTTPS のリバースプロキシ（nginx など）の後ろに置いてください
- CGI で動かす場合、`config.json` とログファイルが Web から読めないようにしてください（[docs/deployment.md](docs/deployment.md)）

詳しくは [SECURITY.md](SECURITY.md) を参照してください。

## テスト

```bash
python3 -m unittest discover -s tests -v
```

## ディレクトリ構成

```
.
├── index.py              # アプリケーション本体（単一ファイル）
├── config.example.json   # 設定ファイルのひな形（config.json にコピーして使う）
├── requirements.txt      # 依存パッケージ
├── deploy/               # 本番配置用のサンプル (systemd / nginx / Apache)
├── docs/                 # ドキュメントとプロジェクトサイト (GitHub Pages)
└── tests/                # 自動テスト (unittest)
```

## ライセンス

Copyright (C) 2026 **[門王 (monou.jp)](https://monou.jp)**

[GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE) の下で公開しています。
改変した SafeExec をネットワーク越しに利用者へ提供する場合は、その利用者に改変後のソースコードを提供する必要があります。

AGPL 以外のライセンスでの利用（商用ライセンス）、カスタマイズ、導入支援については [門王](https://monou.jp) までお問い合わせください。
