# pcap2quiz

`pcap2quiz` は、PCAPファイルからネットワークトラフィック情報を自動解析・要約し、LLM（Ollama経由の Gemma 等）を活用してSOC（Security Operations Center）アナリスト向けの選択式演習クイズを自動生成するツールです。

出力フォーマットとして、ブラウザで即座に動作する**インタラクティブなHTML**およびMoodle等のLMSでインポート可能な**Aiken形式テキスト**に対応しています。

---

## 主な特徴

- 🔍 **多角的なPCAPトラフィック解析 & ディープパケットインスペクション (DPI)**
  - PyShark によるマクロ統計（Top Talkers、DNSクエリ、HTTPリクエスト、TLS SNI、SMBコマンド等）を抽出。
  - `tshark -V -x` による全レイヤーヘッダ詳細および Hex/ASCII 生ペイロードダンプの抽出。
  - 大量データに対応するため、パケットを複数チャンクに自動分割してLLMとやり取りする 2段階処理（Map-Reduce）を採用。
- 🤖 **Structured Output (JSON) による高信頼なクイズ生成**
  - Ollama の JSON Schema 構造化出力を活用し、コードブロックの混入やレイアウト崩れのない安定したクイズデータを生成。
- 🛡️ **客観的解析と誤検知（False Positive）対策プロンプト**
  - 攻撃の決めつけを防止し、正常なトラフィックの場合は「正常判定の根拠」や「プロトコル理解」を問う実践的な問題を作成。
  - ペイロード内の文字列、コマンド、データ、ヘッダフラグ等の具体的な客観的事実に基づいた深い解析問題を生成。
- 🎨 **SOC風インタラクティブHTML**
  - Tailwind CSS を埋め込んだダークモードデザイン。
  - 選択肢クリック時の即時正誤判定、解説表示、スコア集計、再挑戦機能を備えたシングルファイルHTMLを出力。
- 📝 **Moodle (Aiken形式) 対応**
  - Moodle などの小テスト機能へ直接インポート可能なテキストフォーマットにも対応。

---

## 動作要件

- Python 3.10 以上
- [Wireshark / tshark](https://www.wireshark.org/) （PyShark および詳細パケット・ペイロード解析に必要）
- [Ollama](https://ollama.com/) （Local LLM サーバー）
  - 使用モデル例: `gemma:4`, `gemma2` など

### 必須 Python パッケージ
- `pyshark`
- `ollama`

---

## インストール

### CLI ツールとしてインストール

本ツールは `pip` を使用して環境に直接インストールし、コマンドラインツール（`pcap2quiz`）として利用できます。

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

インストール後は、任意の場所から `pcap2quiz` コマンドで実行できます：

```bash
pcap2quiz sample.pcap
```
実行すると、デフォルトで `sample/` ディレクトリ（PCAPファイル名から拡張子を除いた名前）が自動作成され、以下のファイルが出力されます：

- `sample/sample.html` (インタラクティブHTMLクイズ)
- `sample/sample_aiken.txt` (Moodle用Aiken形式テキスト)
- `sample/summary.txt` (パケット解析要約 & チャンク別詳細解析レポート)
- `sample/prompt.txt` (LLM送信プロンプト)
- `sample/response.json` (LLM応答の生JSON)

`sample/sample.html` をブラウザで開くことで、即座にクイズを実行できます。

---

### コマンドライン引数 (オプション)

```bash
pcap2quiz <pcap_file> [options]
```

| オプション | 短縮 | デフォルト | 説明 |
| :--- | :--- | :--- | :--- |
| `--model` | `-m` | `gemma:4` | 使用する Ollama モデル名 |
| `--num-questions` | `-n` | `10` | 生成する問題数 |
| `--output` | `-o` | PCAPベース名 | 出力ディレクトリパス |
| `--html-only` | | `False` | HTML形式のクイズのみ出力 |
| `--aiken-only` | | `False` | Aiken形式のクイズのみ出力 |
| `--max-packets` | | `500` | 解析する最大パケット数 |
| `--chunk-size` | | `15` | 1チャンクあたりのパケット数 |
| `--no-deep` | | `False` | ディープ解析（ペイロード・全項目抽出）を行わず表層サマリのみでクイズ生成 |
| `--prompt-template` | | デフォルト参照 | クイズ生成プロンプトテンプレートファイルパス |
| `--chunk-prompt-template` | | デフォルト参照 | チャンク解析プロンプトテンプレートファイルパス |

---

### 使用例

#### 1. 使用モデルと問題数、出力ディレクトリを指定して生成
```bash
pcap2quiz capture.pcap -m gemma:4 -n 5 -o my_quiz_dir
```

#### 2. HTML 形式のみ出力
```bash
pcap2quiz capture.pcap --html-only
```

#### 3. Moodle 用の Aiken 形式テキストのみ出力
```bash
pcap2quiz capture.pcap --aiken-only
```

#### 4. 解析パケット上限数を増やして精査
```bash
pcap2quiz capture.pcap --max-packets 1000 -n 15
```

---

## 生成されるクイズの例 (HTML)

- **デザイン:** SOC端末をイメージしたダークモードUI
- **機能:**
  - 選択肢をクリックすると、正解 (`✓ 正解`) / 不正解 (`✗ 不正解`) を即座に判定
  - 詳細な解説文を自動アコーディオン表示
  - 全問解答後に最終スコアを表示し、「再挑戦」ボタンで即座にリセット可能

---

## ドキュメント

- [`AGENTS.md`](AGENTS.md): 設計・開発仕様書およびアーキテクチャ詳細
- [`history.md`](history.md): 変更履歴
