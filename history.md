# 変更履歴 (History)

## [2026-09-12] - v1.0.0
### 変更・改善概要
`pcap2quiz.py` のアーキテクチャおよび機能改修を実施。LLMからの直描HTML出力に伴うパース失敗・崩れ問題を解消し、Structured Output (JSON) 方式および事前テンプレートレンダリング方式へ全面移行。

### 追加・変更点

1. **仕様定義ドキュメントの作成 (`AGENTS.md`)**
   - システムアーキテクチャ、処理フロー、JSON Schema、各コンポーネント仕様、CLIインターフェースを定義。

2. **Ollama 構造化出力 (Structured Output) への対応**
   - JSON Schema 形式を定義し `ollama.chat(format=QUIZ_JSON_SCHEMA)` で呼び出す仕様に変更。
   - LLMからの応答失敗や Markdown コードブロックの混入を防止し、確実にパース可能なJSONデータを取得。

3. **PCAP 解析サマリ抽出の強化 (`extract_pcap_summary`)**
   - 通信フロー統計およびプロトコル別集計処理を実装:
     - Top Talkers (通信量の多い IP アドレスペア)
     - DNS Query リクエスト一覧・集計
     - HTTP Request (Method, Host/URI, User-Agent)
     - TLS/SSL SNI (Server Name Indication)
     - SMB コマンド集計
   - トラフィックの全体像をLLMに提示し、SOC実務に即した質の高い問題作成を実現。

4. **インタラクティブ HTML レンダラーの実装 (`render_html`)**
   - Tailwind CSS を活用した SOC 風ダークモードテンプレートの埋め込み。
   - 選択肢クリック時の動的正誤判定、解説表示、スコア集計、再挑戦ボタンを搭載したスタンドアロン型 HTML を生成。

5. **Moodle 向け Aiken 形式レンダラーの実装 (`render_aiken`)**
   - Aiken フォーマット準拠のテキストエクスポート機能。

6. **CLI オプションの拡充**
   - `-n, --num-questions`: 生成問題数の指定 (デフォルト: 10)
   - `-m, --model`: 使用モデルの指定 (デフォルト: `gemma:4`)
   - `--max-packets`: 解析パケット数の指定 (デフォルト: 500)
   - `-f, --format`: 出力フォーマットの指定 (`html` / `aiken`)

## [2026-09-13] - v1.0.1
### 変更・改善概要
正常通信のパケットであっても無理に「攻撃の兆候」と解釈してしまう誤検知（ハルシネーション）を防止するため、Ollama（LLM）への提示プロンプトを大幅に強化。

### 追加・変更点
1. **客観的解析とハルシネーション防止指示の追加 (`pcap2quiz.py`)**
   - サマリに存在する事実（IP, ポート, ドメイン名等）のみに基づく問題生成を徹底（存在しない攻撃ログの決めつけ・創作を禁止）。
2. **正常トラフィックの適切な評価・出題**
   - 明確な攻撃が見られない場合は、無理に攻撃と扱わず「正常通信の特定・理解」「正常判定の根拠」「誤検知（False Positive）防止の視点」を問う問題を作成するよう指示を改修。
3. **ドキュメント更新 (`AGENTS.md`)**
   - プロンプトの設計方針改修に伴い、`AGENTS.md` の Quiz Engine 仕様を更新。

## [2026-09-13] - v1.0.2
### 変更・改善概要
Ollama のバージョンアップや長文応答生成時に発生していた「`Unterminated string` （JSONパースエラー）」を防止するための修正。

### 追加・変更点
1. **Ollama 生成トークン数およびコンテキストサイズの拡張**
   - `ollama.chat` の `options` に `num_predict: 8192` および `num_ctx: 8192` を設定し、出力途切れを回避。
2. **解説文章の長大化防止プロンプトの調整**
   - `explanation` の生成指示に「根拠を添えて簡潔（2〜3文程度）に記載」を追加し、トークン上限超過を抑制。

## [2026-09-13] - v1.0.3
### 変更・改善概要
正常トラフィックの解説において、無理に「攻撃の前兆」「偵察」「攻撃の準備」などと結びつける問題が生成される現象を防ぐため、プロンプトの制約条件を厳格化。

### 追加・変更点
1. **正常通信に対する禁止事項の明記 (`pcap2quiz.py`)**
   - 明確な悪意・異常の根拠がない通信を「攻撃の前兆」「攻撃の準備」「偵察」「不審な通信」と決めつけることを絶対遵守事項として厳禁化。
   - 正常通信については、無理にインシデントと結びつけず「通信相手の特定」「正常なプロトコル挙動理解」「正常判定の分析手順」「過検知・誤検知（False Positive）の防止手法」を問う形式に限定するようプロンプトを強化。
2. **仕様書の同期更新 (`AGENTS.md`)**
   - `AGENTS.md` の Quiz Engine 仕様に本制約条件を反映。

## [2026-09-13] - v1.0.4
### 変更・改善概要
出題内容を「パケットから直接確認できる客観的事実」に特化させ、SOCアナリストとしての一般的行動・手順を問う問題を排除するためのプロンプトおよび仕様の修正。

### 追加・変更点
1. **パケット内容・事実に基づく問題設定の厳格化 (`pcap2quiz.py`)**
   - パケットキャプチャ（IP, ポート, 通信数, DNS名, HTTP/TLS情報等）から直接確認できる事実や、その論理的帰結に関する問題のみを出題するようプロンプトを厳格化。
2. **SOC一般的行動・対応選択に関する出問の禁止**
   - 「エスカレーション手順」「端末隔離の判断」「SOCアナリストとしての次の一手」など、パケット解析そのものではなくSOC運用上の対応手順を問う問題の生成を禁止。
3. **仕様書の更新 (`AGENTS.md`)**
   - 上記の出題範囲および禁止事項を `AGENTS.md` の Quiz Engine 仕様に同期反映。

## [2026-09-13] - v1.1.0
### 変更・改善概要
対応プロトコルの増加に伴うコードの肥大化・複雑化（破綻）を防ぐため、プロトコル解析ロジックを Strategy パターン（プラグイン構造）へリファクタリング。

### 追加・変更点
1. **プロトコル解析モジュール (`parsers/`) の新設**
   - `parsers/base.py`: プロトコル抽出器の抽象基底クラス `BaseExtractor` および統合管理クラス `ProtocolManager` を定義。
   - プロトコル別アナライザーへの切り出し:
     - `parsers/flow.py`: IPペア通信量・パケット概要サンプル (`FlowExtractor`)
     - `parsers/dns.py`: DNSクエリ抽出 (`DNSExtractor`)
     - `parsers/http.py`: HTTPリクエスト抽出 (`HTTPExtractor`)
     - `parsers/tls.py`: TLS SNI抽出 (`TLSExtractor`)
     - `parsers/smb.py`: SMBコマンド抽出 (`SMBExtractor`)
   - `parsers/__init__.py`: デフォルト抽出器を一括登録する `get_default_manager()` を実装。
2. **`pcap2quiz.py` の構造化・保守性向上**
   - `extract_pcap_summary` 内の長大な `if-elif` 条件分岐を全廃し、`ProtocolManager` 経由の処理委譲へリファクタリング。
   - 新しいプロトコルを追加する際、メイン処理を改修せず新クラスを追加・登録するのみで対応可能に（開閉原則の実現）。

## [2026-09-13] - v1.2.0
### 変更・改善概要
新規プロトコル対応として FTP プロトコル解析モジュール (`FTPExtractor`) を追加し、FTP セッション・コマンド・レスポンス等の要約抽出に対応。

### 追加・変更点
1. **FTP プロトコルアナライザーの追加 (`parsers/ftp.py`)**
   - `FTPExtractor` クラスを実装し、FTP コマンド（`USER`, `RETR`, `STOR` 等）、引数、応答コード（`220`, `230`, `530` 等）、およびログイン試行ユーザー名を抽出・集計。
2. **`ProtocolManager` への登録 (`parsers/__init__.py`)**
   - デフォルトマネージャーに `FTPExtractor` をインポート・登録し、PCAP解析時に自動でFTPトラフィック要約を出力・プロンプトに反映できるよう拡張。
3. **仕様書・ドキュメントの同期更新 (`AGENTS.md`)**
   - `AGENTS.md` の標準対応プロトコル一覧に `FTPExtractor` の情報を追加。

## [2026-09-13] - v1.3.0
### 変更・改善概要
新規プロトコル対応として SMTP、POP3、IMAP の電子メール関連プロトコル解析モジュールを追加し、メール送受信トラフィックの集計・要約抽出に対応。

### 追加・変更点
1. **電子メール関連プロトコルアナライザーの追加 (`parsers/`)**
   - `parsers/smtp.py`: `SMTPExtractor` クラスを実装し、SMTP コマンド（`HELO`, `MAIL FROM`, `RCPT TO` 等）、レスポンス、送信元/送信先メールアドレスを抽出・集計。
   - `parsers/pop3.py`: `POP3Extractor` クラスを実装し、POP3 コマンド（`USER`, `PASS`, `RETR` 等）、レスポンス（`+OK`, `-ERR`）、ログイン試行ユーザー名を抽出・集計。
   - `parsers/imap.py`: `IMAPExtractor` クラスを実装し、IMAP コマンド（`LOGIN`, `SELECT`, `FETCH` 等）、レスポンス、ログイン試行ユーザー名を抽出・集計。
2. **`ProtocolManager` への登録 (`parsers/__init__.py`)**
   - デフォルトマネージャーに `SMTPExtractor`, `POP3Extractor`, `IMAPExtractor` をインポート・登録し、PCAP解析時に自動でメール通信要約を出力・プロンプトに反映できるよう拡張。
3. **仕様書・ドキュメントの同期更新 (`AGENTS.md`)**
   - `AGENTS.md` の標準対応プロトコル一覧に `SMTPExtractor`, `POP3Extractor`, `IMAPExtractor` の情報を追加。


## [2026-09-13] - v1.4.0
### 変更・改善概要
生成されるクイズ概要（`description`）のテンプレート文字列「提供されたPCAP」を、ユーザーがコマンドライン引数で指定した入力PCAPファイル名（パスを除いたファイル名）へ動的に変更・反映するよう改善。

### 追加・変更点
1. **入力PCAPファイル名の抽出処理 (`pcap2quiz.py`)**
   - `os.path.basename` を用いて、CLI引数のファイルパスからパスを除外した純粋なファイル名を抽出。
2. **Ollamaプロンプト・生成テンプレートの変更 (`pcap2quiz.py`)**
   - `generate_quiz_with_ollama` に `pcap_filename` 引数を追加し、プロンプト内の出力仕様にファイル名指定を追加。`description` フィールドへ「`<ファイル名>` の解析サマリに含まれる事実のみに基づき...」と出力されるよう制御。

## [2026-09-14] - v1.5.0
### 変更・改善概要
オフライン（インターネット接続不可）環境でのHTML表示崩れを防止するため、Tailwind CSS JSファイルをプロジェクト内に同梱し、HTML生成時に出力先ディレクトリの `assets/` フォルダへ自動コピーする仕組みを導入。

### 追加・変更点
1. **アセットファイルの同梱 (`assets/tailwindcss.js`)**
   - オフライン動作に必要な Tailwind CSS standalone スクリプトを `assets/` ディレクトリ内に配置。
2. **HTML テンプレートのローカル参照化 (`pcap2quiz.py`)**
   - `<script src="https://cdn.tailwindcss.com"></script>` から相対パス `<script src="assets/tailwindcss.js"></script>` へ変更。
3. **アセット自動コピー処理の追加 (`pcap2quiz.py`)**
   - HTML形式での生成時、`pcap2quiz.py` が配置されている `assets/` 内のファイルを、出力指定されたHTMLファイルと同一ディレクトリの `assets/` へ自動的にコピーする処理を追加。

## [2026-09-14] - v1.6.0
### 変更・改善概要
`pcap2quiz.py` 内にヒアドキュメント形式でハードコードされていた HTML テンプレートを外部ファイル (`templates/quiz_template.html`) へ切り出し、テンプレートベースのレンダリング処理へリファクタリング。

### 追加・変更点
1. **HTML テンプレートファイルの独立化 (`templates/quiz_template.html`)**
   - Python コード内から HTML / JavaScript / Tailwind CSS の構造を分離し、独立した `quiz_template.html` ファイルとして新設。
   - エディタの構文ハイライトや補完の恩恵を受けられるようにし、デザインやスクリプトの保守性・可読性を向上。
2. **テンプレート読み込み・埋め込みロジックの改修 (`pcap2quiz.py`)**
   - `render_html` 関数を改修し、`templates/quiz_template.html` をオープンして `{title}`, `{description}`, `{questions_json}` を動的に置換・埋め込んで完全な HTML を生成するよう変更。
3. **仕様書・ドキュメントの同期更新 (`AGENTS.md`, `history.md`)**
   - `AGENTS.md` の HTML Render 仕様に外部テンプレートファイルの参照に関する記述を追加し、`history.md` に本変更履歴を追記。

## [2026-09-15] - v1.7.0
### 変更・改善概要
Ollama問い合わせ用プロンプトテキストを外部テンプレートファイル (`templates/quiz_prompt.txt`) へ切り出し、プロンプトの調整や変更をコード修正なしで行えるようリファクタリング。合わせてCLI引数に `--prompt-template` オプションを追加。

### 追加・変更点
1. **プロンプトテンプレートファイルの作成 (`templates/quiz_prompt.txt`)**
   - Pythonコード内にハードコードされていたプロンプト文字列・客観的事実限定ルール等を分離し、`templates/quiz_prompt.txt` として独立化。
2. **プロンプト読み込み・挿入処理の改修 (`pcap2quiz.py`)**
   - `generate_quiz_with_ollama` 関数にて外部テンプレートファイルを読み込み、`str.format` でパラメータ（`pcap_filename`, `num_questions`, `summary_text`）を挿入する処理へ変更。
3. **CLI引数へのプロンプトテンプレート指定オプション追加 (`pcap2quiz.py`)**
   - `--prompt-template` 引数を追加し、任意のカスタムプロンプトテンプレートファイルを外部から指定可能に設定。
4. **仕様書の同期更新 (`AGENTS.md`)**
   - `AGENTS.md` の Quiz Engine 仕様および CLI オプション説明にプロンプトテンプレートに関する記述を追加。

## [2026-09-15] - v1.8.0
### 変更・改善概要
出力ファイル構造および CLI 出力オプションの刷新。1回の実行でトレーサビリティ（再現性・デバッグ性）を確保するため、PCAPファイル名ベースのディレクトリへ5つの関連ファイル（HTML, Aiken, パケット要約, プロンプト, 生JSON）を一括出力する構造へ拡張。

### 追加・変更点
1. **ディレクトリ作成および5ファイルの自動一括出力**
   - デフォルトで PCAP ファイル名（拡張子除く）のディレクトリを作成し、以下のファイルを出力するよう改修:
     - `<PCAPベース名>.html`: インタラクティブHTML形式クイズ
     - `<PCAPベース名>_aiken.txt`: Moodle用Aiken形式クイズ
     - `summary.txt`: パケット解析要約テキスト
     - `prompt.txt`: LLMに与えた入力プロンプトテキスト
     - `response.json`: LLMから返された生JSONデータ
2. **CLI 出力フォーマット指定オプションの改修 (`pcap2quiz.py`)**
   - 単一ファイル指定の `--format` (`-f`) オプションを廃止。
   - ディレクトリパス指定の `-o, --output` オプションへ変更。
   - クイズ出力形式の制御用フラグ `--html-only` および `--aiken-only` を追加（未指定時は両方出力）。
3. **ドキュメント類の同期更新 (`AGENTS.md`, `README.md`)**
   - `AGENTS.md` および `README.md` の使用法・出力仕様・CLIオプション一覧を新しいディレクトリ出力仕様に更新。

## [2026-09-15] - v1.9.0
### 変更・改善概要
Python パッケージ（CLI ツール）化に対応し、`pip install .` や `pip install -e .` による環境へのインストールを可能に改修。`site-packages` 直下での名前衝突を防ぎ、アセットやテンプレートを安全に参照できるようパッケージ専用ディレクトリ構造（`pcap2quiz/`）へリファクタリング。

### 追加・変更点
1. **`pyproject.toml` の作成**
   - PEP 621 形式のビルド設定を定義し、CLI エントリーポイント `pcap2quiz = pcap2quiz.cli:main` を登録。
2. **専用パッケージ構造（`pcap2quiz/`）への移行 (`git mv`)**
   - 変更履歴を維持したまま `git mv` で全ファイル・モジュールを `pcap2quiz/` ディレクトリ配下に再配置。
   - `pcap2quiz/__init__.py` (バージョン `1.9.0`) および `pcap2quiz/__main__.py` を新設。
3. **インポート文の更新**
   - パッケージ化に合わせて内部モジュールのインポートパスを `pcap2quiz.parsers` 等へ修正。

## [2026-10-14] - v2.0.0
### 変更・改善概要
従来の表層的なプロトコルサマリのみの解析から脱却し、パケットヘッダ全項目および生ペイロード（Hex/ASCIIダンプ）を抽出してディープパケットインスペクション（DPI）を行う2段階チャンク処理パイプライン（Map-Reduce）を導入。パケット数・データ量増加に伴うLLMコンテキスト超過や出力途切れを防止しつつ、深いパケット解析能力を訓練できる選択式クイズの自動生成を実現。

### 追加・変更点
1. **パケット全項目・生ペイロード抽出モジュール (`deep_packet.py`) の新設**
   - `tshark -V -x` を活用し、全レイヤーのフィールド項目および Hex/ASCII ペイロードダンプを高速・高精度に抽出。
   - フレーム境界（`(?m)^(?=Frame \d+: )`）による正確なパケット分割。
   - 1チャンクあたりのパケット数（`--chunk-size`、デフォルト: 15）および文字数上限に応じた動的チャンク分割処理を実装。
2. **2段階処理パイプライン (Map-Reduce) の実装**
   - **Mapフェーズ (`templates/chunk_analysis_prompt.txt`):** チャンクごとに LLM を呼び出し、各パケットのヘッダフラグ・値やペイロード（平文文字列、コマンド、データ、エンコード等）に含まれる客観的事実を詳細に抽出した中間レポートを生成。生Hexダンプの丸ごと再出力を禁止し、各パケット2〜4行の高密度な箇条書き形式での要約を義務付け。
   - **Reduceフェーズ (`templates/quiz_prompt.txt`):** 全チャンクの中間レポートと全体マクロ統計サマリを統合し、深いパケット解析能力を問う実践的な選択式クイズを一括生成。
3. **中間レポートのトークン消費抑制とサニタイズ処理 (`deep_packet.py`)**
   - `sanitize_chunk_report` 関数を追加し、モデルが誤って出力した生Hexダンプの長大な繰り返しを自動検知して省略・圧縮。LLMコンテキスト上限（8k等）到達による出力途切れを根本的に防止。
4. **プロンプトおよび客観的事実・ハルシネーション防止ルールの強化**
   - ペイロード内の具体的な文字列・データ・コマンドや詳細ヘッダフラグに関する客観的事実に基づく出題要件を定義。
   - 存在しない攻撃の決めつけやSOC一般的行動（隔離・エスカレーション）の出題禁止を徹底維持。
5. **JSON Schema 配列制約と途切れJSONの自己修復機能 (`cli.py`)**
   - `get_quiz_json_schema(num_questions)` を導入し、指定された問題数をスキーマの `minItems` に設定して問題数の不足を防止。
   - `repair_truncated_quiz_json` 関数を新設。万が一コンテキスト上限等で末尾が途切れた不完全なJSON文字列から、完全に生成済みの問題オブジェクトを自動抽出・構文修復して安全に出力するフォールバック処理を導入。
6. **CLI オプションの拡張 (`cli.py`)**
   - `--chunk-size INT`: 1チャンクあたりのパケット数（デフォルト: 15）。
   - `--no-deep`: ディープ解析を行わず従来の表層サマリのみでクイズを生成する互換モードフラグ。
   - `--chunk-prompt-template PATH`: チャンク解析用プロンプトテンプレートの指定。
7. **仕様書・ドキュメントの同期更新 (`AGENTS.md`, `README.md`, `history.md`)**
   - アーキテクチャ図、処理フロー、CLIオプション、データ形式の更新。




## [2026-12-01] - v3.0.0
### 変更・改善概要
`pyshark` 依存を廃止して `tshark` による 2 パス適応型統計抽出 (`stats.py`) へ完全移行し、マクロ統計（プロトコル階層 / Endpoints・Conversations）とミクロ解析（全パケットのチャンク分割 DPI）の各段階から分散して「クイズ候補＋サマリー」を生成・収集するアーキテクチャへ刷新。`--max-packets` を廃止し、`--max-chunks` 安全弁と `--questions-per-file`（デフォルト: 10）による分割出力を導入。

### 追加・変更点
1. **適応型 `tshark` 統計抽出モジュール (`stats.py`) の新設**
   - Pass 1 (`-z io,phs`) で全体プロトコル階層・占有率を把握し、Pass 2 で出現レイヤーの `endpoints` / `conv`（フィルタ付き含む）および顕著なアプリケーションプロトコル統計（`dns_qr,tree`, `http,tree`, `http_req,tree`, `smb2,srt`, `credentials` 等）を動的抽出。
   - 空テーブルの自動除外、通信量降順ソート、上位 `--stats-top-n` 件トリミングおよび空白圧縮によるトークン最適化を実装。
   - `pyshark` 依存、`parsers/` ディレクトリ、および `cli.py` の `asyncio` 互換パッチを廃止。
2. **分散クイズ生成・収集パイプラインの実装 (`llm.py`, `deep_packet.py`, `cli.py`)**
   - 統計フェーズ（プロトコル統計 / Endpoints・Conversations）と各パケットチャンクの双方から `summary` と `questions` を共通 JSON Schema で取得。
   - マクロ統計サマリーを全パケットチャンクへ共通コンテキストとして渡し、チャンク境界を越えた文脈補完を実現。
   - `--max-packets` を廃止し、LLM 呼び出し回数の上限ガードとして `--max-chunks`（デフォルト: 20、0 で無制限）を導入。
   - LLM を呼び出さず抽出パケット数と総チャンク数のみを計算する `--count-only`（別名 `--dry-run`）モードを追加。
   - `-n`（`--num-questions`）は任意の上限指定（未指定時は自動収集）へ変更し、超過時は `templates/select_quiz_prompt.txt` による重複排除・バランス選抜を実施。
3. **分割エクスポート & 目次ページ対応 (`cli.py`, `templates/quiz_template.html`, `templates/index_template.html`)**
   - `--questions-per-file`（デフォルト: 10、0 で単一ファイル）に基づき、`*_part01.html` / `*_part01_aiken.txt` 等へ自動分割出力。
   - 複数パート生成時は目次ページ `index.html` を生成し、HTML 問題カードには出題元バッジ (`source`) と HTML エスケープ処理を追加。
4. **プロンプトテンプレートとドキュメントの刷新**
   - `templates/protocol_stats_prompt.txt`, `templates/flow_stats_prompt.txt`, `templates/chunk_quiz_prompt.txt`, `templates/select_quiz_prompt.txt` を新設（旧 `quiz_prompt.txt`, `chunk_analysis_prompt.txt` は廃止）。
   - `AGENTS.md`, `README.md`, `pyproject.toml` を v3.0.0 仕様へ同期更新。
