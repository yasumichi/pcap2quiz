# pcap2quiz

`pcap2quiz` は、`tshark` による適応型トラフィック統計およびディープパケットインスペクション（DPI）を行い、LLM（Ollama経由の Gemma 等）を活用して SOC（Security Operations Center）アナリスト向けの選択式演習クイズを自動生成するツールです。

出力フォーマットとして、ブラウザで即座に動作する**インタラクティブなHTML**（問題数に応じた自動分割・目次ページ対応）および Moodle 等の LMS でインポート可能な**Aiken形式テキスト**に対応しています。

---

## 主な特徴

- 🔍 **適応型 `tshark` 統計解析 (2-Pass Statistics) & DPI**
  - **Pass 1 (`-z io,phs`)**: PCAP 全体のプロトコル階層統計を抽出し、出現レイヤーおよび顕著なアプリケーションプロトコルを自動特定。
  - **Pass 2 (動的統計)**: Endpoints / Conversations（フィルタ付き含む）および顕著なアプリプロトコル固有統計（`dns_qr,tree`, `http,tree`, `http_req,tree`, `smb2,srt`, `credentials` 等）を動的に抽出。
  - **チャンク別 DPI (`tshark -V -x`)**: 全パケット詳細と Hex/ASCII 生ペイロードをチャンク分割し、マクロ統計サマリーを共通コンテキストとして各チャンクからクイズ候補とサマリーを生成。
- 🤖 **Structured Output (JSON) による高信頼な分散クイズ生成・収集**
  - Ollama の JSON Schema 構造化出力を活用し、統計フェーズおよび各パケットチャンクから客観的事実に基づく問題候補を収集。
  - `--max-chunks` による処理上限ガード、`--questions-per-file`（デフォルト: 10）によるパート分割出力に対応。
- 🛡️ **客観的解析と誤検知（False Positive）対策プロンプト**
  - 攻撃の決めつけを防止し、正常なトラフィックの場合は「正常判定の根拠」や「プロトコル理解」を問う実践的な問題を作成。
  - ペイロード内の文字列、コマンド、データ、ヘッダフラグ等の具体的な客観的事実に基づいた深い解析問題を生成。
- 🎨 **SOC風インタラクティブHTML（分割・目次ページ対応）**
  - Tailwind CSS を埋め込んだダークモードデザイン。各問題に出題元（`Protocol Statistics`, `Endpoints / Conversations`, `Frame 1 - 15` 等）のバッジを表示。
  - 選択肢クリック時の即時正誤判定、解説表示、スコア集計、再挑戦機能を搭載。
  - 問題数が `--questions-per-file` を超えた場合は自動でパート分割し、目次ページ `index.html` を生成。
- 📝 **Moodle (Aiken形式) 対応**
  - Moodle などの小テスト機能へ直接インポート可能なテキストフォーマットにも対応（分割時はパート別に出力）。

---

## 動作要件

- Python 3.10 以上
- [Wireshark / tshark](https://www.wireshark.org/) （統計抽出および詳細パケット・ペイロード解析に必要）
- [Ollama](https://ollama.com/) （Local LLM サーバー）
  - 使用モデル例: `gemma:4`, `gemma2` など

### 必須 Python パッケージ
- `ollama`

---

## インストール

```bash
# リポジトリ直下に移動
cd pcap2quiz

# 通常インストール
pip install .

# 開発向け（編集可能モード: コード変更が即座に反映されます）
pip install -e .
```

> **注意:** パケット解析を動作させるために、システムに `tshark` (Wireshark) がインストールされている必要があります。

---

## 使い方

### 基本的な実行例

```bash
pcap2quiz sample.pcap
```

実行すると、デフォルトで `sample/` ディレクトリ（PCAPファイル名から拡張子を除いた名前）が自動作成され、以下のファイルが出力されます：

- 問題数が `--questions-per-file`（デフォルト: 10）以下の場合：
  - `sample/sample.html` (インタラクティブHTMLクイズ)
  - `sample/sample_aiken.txt` (Moodle用Aiken形式テキスト)
- 問題数が `--questions-per-file` を超える場合：
  - `sample/index.html` (パート一覧目次ページ)
  - `sample/sample_part01.html`, `sample/sample_part02.html`, ...
  - `sample/sample_part01_aiken.txt`, `sample/sample_part02_aiken.txt`, ...
- トレーサビリティ用ファイル：
  - `sample/summary.txt` (tshark 統計情報 & 各フェーズの生成サマリー)
  - `sample/prompts/` (各フェーズで LLM に送信したプロンプト群)
  - `sample/response.json` (収集・統合された全クイズ JSON)

---

### コマンドライン引数 (オプション)

```bash
pcap2quiz <pcap_file> [options]
```

| オプション | 短縮 | デフォルト | 説明 |
| :--- | :--- | :--- | :--- |
| `--model` | `-m` | `gemma:4` | 使用する Ollama モデル名 |
| `--num-questions` | `-n` | `None` (自動) | 生成問題数の上限目安（未指定時は全候補を収集） |
| `--output` | `-o` | PCAPベース名 | 出力ディレクトリパス |
| `--locale` | `-l` | 環境変数に従う | UI・メッセージ・プロンプトのロケール（例: `C`, `ja`） |
| `--html-only` | | `False` | HTML形式のクイズのみ出力 |
| `--aiken-only` | | `False` | Aiken形式のクイズのみ出力 |
| `--chunk-size` | | `15` | 1チャンクあたりのパケット数 |
| `--max-chunks` | | `20` | 詳細解析する最大チャンク数（`0` で無制限） |
| `--questions-per-file` | | `10` | 1ファイルあたりの最大問題数（`0` で分割なし） |
| `--stats-top-n` | | `30` | Endpoints / Conversations 等の各テーブル上位出力件数 |
| `--protocol-threshold` | | `1.0` | 詳細統計を取得するプロトコル最小占有率 `[%]` |
| `--no-deep` | | `False` | パケットチャンク解析を行わず統計フェーズのみでクイズ生成 |
| `--count-only` (`--dry-run`) | | `False` | LLMを呼び出さず、抽出パケット数と総チャンク数の計算のみを実行 |
| `--protocol-prompt` | | デフォルト参照 | プロトコル統計用プロンプトテンプレートパス |
| `--flow-prompt` | | デフォルト参照 | Endpoints / Conversations 用プロンプトテンプレートパス |
| `--chunk-prompt` | | デフォルト参照 | パケットチャンク用プロンプトテンプレートパス |

---

### 使用例

#### 1. パケット量に応じて全チャンクからクイズを生成（10問ごとに自動分割）
```bash
pcap2quiz capture.pcap -m gemma:4 --max-chunks 0
```

#### 2. 問題数上限を 12 問に絞り、1ファイルにまとめて出力
```bash
pcap2quiz capture.pcap -n 12 --questions-per-file 0
```

#### 3. 統計情報のみから素早く出題（DPI チャンク解析をスキップ）
```bash
pcap2quiz capture.pcap --no-deep
```

---

## ドキュメント

- [`AGENTS.md`](AGENTS.md): 設計・開発仕様書およびアーキテクチャ詳細
- [`history.md`](history.md): 変更履歴
