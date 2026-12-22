# 変更履歴

このプロジェクトの主な変更点を記録します。バージョン番号は [Semantic Versioning](https://semver.org/lang/ja/) に従います。

## [1.3.1] - 2026-12-23

### 追加

- 公開デモ用の設定 `DEMO_PASSWORD`。デモモードのとき、ログイン画面にデモ用パスワードを表示し、ボタンで入力欄に入れられるように

### 修正

- `.htaccess` の RewriteRule で `index.py` を URL から隠して CGI で動かしている場合に、リンクやフォームの送信先が `/index.py/login/login` のような誤った URL になる問題（LiteSpeed など、`SCRIPT_NAME` にパスを含めて渡すサーバーで発生）

## [1.3.0] - 2026-12-22

セキュリティを中心とした大幅な改修です。**1.2 系からの更新時は設定ファイルの変更が必要です**（下の「アップグレード手順」を参照）。

### セキュリティ

- **認証 Cookie に平文パスワードを保存していた問題を修正**。HMAC 署名付きのセッショントークン（有効期限付き）に変更し、`HttpOnly` / `SameSite=Strict` / HTTPS 時の `Secure` 属性を付与
- **CSRF 対策を追加**。コマンド実行とログアウトに CSRF トークンを必須化し、ログアウトを POST のみに変更
- **設定ファイルが壊れている・存在しない場合に既定パスワード `adminpass` で起動していた問題を修正**。設定に問題がある場合は起動せず、エラーページを返す
- 既定パスワード (`adminpass` など) や 8 文字未満のパスワードを拒否
- PBKDF2-SHA256 によるパスワードハッシュ (`PASSWORD_HASH`) に対応し、`--hash-password` で生成できるように
- パスワード比較をタイミング攻撃に強い方式に変更
- ログイン失敗回数による IP 単位のロックを追加（CGI でも有効になるようファイルに記録）
- `X-Forwarded-For` を既定で信用しないように変更（偽装によるログ改ざん・ロック回避を防止）
- Content-Security-Policy、X-Frame-Options、X-Content-Type-Options、Referrer-Policy、Cache-Control などのセキュリティヘッダーを追加
- 外部 CDN からの CSS / JavaScript の読み込みをやめ、CSP で外部ドメインを一切許可しない設定に（詳細は「画面の作り直し」を参照）
- ログに改行などの制御文字を書き込めないように（ログインジェクション対策）
- 内蔵サーバーのデバッグモードと自動リロードを既定で無効化し、待ち受けアドレスを `127.0.0.1` に

### 画面の作り直し

- 画面をゼロから作り直し、Bootstrap（CDN）への依存をなくしました。CSS / JavaScript / アイコンを本体に内蔵しているため、インターネットに接続できないサーバーでも表示が崩れません。CSP も外部ドメインを一切許可しない設定になりました
- コマンドをプルダウンではなく一覧で表示し、説明と実際に実行されるコマンドラインを確認してから実行できるように
- ページを移動せずにコマンドを実行し、実行中は経過時間を表示。結果は新しい順に履歴として残ります（JavaScript が無効な場合は従来どおりフォーム送信で動作）
- 実行結果を成功 / 失敗 / タイムアウトで色分けし、終了コード・実行時間・完了時刻を表示
- コマンドのグループ分け (`group`) と、実行前の確認ダイアログ (`confirm`) を追加
- コマンドが 6 件以上ある場合は絞り込み検索を表示（`/` キーで移動）
- 環境情報ページを「システム」「メモリ」「ディスク」「ランタイム」の一覧表示に変更し、パッケージ一覧は折りたたみ表示に
- ログイン画面にパスワードの表示切り替えを追加。ログイン制限中はその旨と待ち時間を表示
- ダークモード（OS の設定に追従）とスマートフォン表示に対応
- コマンド実行用の JSON API `POST /api/run` を追加（画面から利用。ログインと CSRF トークンが必要）

### 追加

- コマンドごとに `description`（説明）、`timeout`、`cwd`（作業ディレクトリ）、`shell` を設定できるオブジェクト形式
- 配列形式のコマンド（シェルを経由しない実行）
- コマンドのタイムアウト (`COMMAND_TIMEOUT`) と出力サイズ上限 (`MAX_OUTPUT_BYTES`)
- 実行結果に終了コードと実行時間を表示
- 設定項目 `HOST` / `PORT` / `SESSION_LIFETIME` / `COOKIE_SECURE` / `LOGIN_MAX_ATTEMPTS` / `LOGIN_LOCKOUT_SECONDS` / `LOCKOUT_FILE` / `TRUST_PROXY_HEADERS` / `ENABLE_ENVINFO` / `DEMO_MODE` / `OUTPUT_ENCODING` / `DEBUG`
- コマンドラインオプション `--config` / `--host` / `--port` / `--cgi` / `--hash-password` / `--check-config` / `--version`
- 環境変数 `SAFEEXEC_CONFIG` で設定ファイルの場所を指定可能に
- CGI 環境の自動判定 (`GATEWAY_INTERFACE`)
- WSGI エントリポイント `index:application`
- 内蔵サーバーをマルチスレッド化（長時間のコマンド実行中も他の画面を操作可能）

### 修正

- 日本語などの非 ASCII 文字を含むコマンド名が「許可されていないコマンド」として拒否される問題
- CGI でサブパス（例: `/cgi-bin/index.py`）に配置した場合に、リンクやリダイレクト先がサイトのルートになってしまう問題
- 環境情報ページで「Node.js」の項目が開けない問題（要素 ID に `.` が含まれていたため）
- Windows 11 で `wmic` が使えない場合にディスク・メモリ情報が取得できない問題
- 環境情報の `pip list` が SafeExec を動かしている Python と別の Python を参照していた問題
- 環境情報の取得でコマンドが応答しない場合に画面が固まる問題（タイムアウトを追加）
- Python 3.15 以降（UTF-8 モードが既定）の Windows でコマンド出力が文字化けする問題
- 許可されていないコマンドが送られた場合に、画面に何も表示されなかった問題
- 設定ファイルや `demo.flag` をカレントディレクトリ基準で探していたため、起動場所によって読み込めなかった問題（`index.py` のあるディレクトリが基準に）
- 英語版 Windows など日本語を表示できないコンソールで `--check-config` が異常終了する問題
- Windows で配列形式のコマンドを画面に表示する際、POSIX 形式の引用符で表示されていた問題

### 変更

- 必要な Python のバージョンを 3.8 以上に、Bottle を 0.13 以上に変更
- 設定ファイルのひな形を `config.example.json` に変更し、`config.json` をリポジトリの管理対象外に
- 既定のログファイル名を `safeexec.log` に変更
- テストを `unittest` ベースの自動テストに書き直し、GitHub Actions で実行するように

### アップグレード手順 (1.2.x → 1.3.0)

1. `pip install -r requirements.txt` で Bottle 0.13 以上に更新します
2. `python index.py --hash-password` でパスワードハッシュを生成し、`config.json` の `PASSWORD` を削除して `PASSWORD_HASH` に設定します（`PASSWORD` を残す場合は 8 文字以上かつ `adminpass` 以外にしてください）
3. `"./index.cgi": "./index.cgi"` のように SafeExec 自身を実行する項目が `ALLOWED_COMMANDS` にあれば削除します
4. 既定の `CGI_MODE` は `false` になりました。CGI 環境は自動判定されるため、通常は設定不要です
5. `python index.py --check-config` で設定を確認します
6. 更新後はすべての利用者が再ログインする必要があります

## [1.2.1]

- Windows 環境などでコマンド出力にマルチバイト文字が含まれる場合に `UnicodeDecodeError` が発生する問題を修正。`encoding='utf-8'` の指定をやめ、`errors='replace'` で環境に合わせてデコードするように変更

## [1.2.0]

- パスワードや許可コマンドを `config.json` で管理できるように変更
- Python 標準の `logging` モジュールでロギングを再実装（ファイルに書けない場合も動作を継続）
- Bootstrap Icons の導入、結果のコピー機能、実行中のスピナー表示を追加

## [1.1.0]

- テストファイルを `tests/` ディレクトリに移動
- 情報を `README.md` に集約

## [1.0.1]

- コマンド実行ログ機能を削除
- コマンド実行結果が表示されない問題を修正、出力がない場合のメッセージを追加

## [1.0.0]

- 初回リリース

[1.3.1]: https://github.com/monou-jp/SafeExec-OSS/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/monou-jp/SafeExec-OSS/compare/v1.2.1...v1.3.0
