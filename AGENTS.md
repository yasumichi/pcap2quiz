# AGENTS.md - pcap2quiz 設計・開発仕様書

## 1. 概要
`pcap2quiz` は、PCAPファイルからネットワークトラフィック情報を解析・要約し、LLM（Ollama経由の Gemma 等）を活用してSOC（Security Operations Center）アナリスト向けの選択式クイズ（HTML形式 / Aiken形式）を自動生成するツールです。

## 2. 目的・解決する課題
- **現状の課題:** 
  - LLMへ直接HTML出力させるとMarkdownコードブロックや不要な解説が混入し、直接閲覧・実行可能なHTMLファイルが正常に生成されない。
  - プロトコルサマリのみの表層的な情報では、ペイロード内部の文字列、実行コマンド、エンコードデータ、ヘッダフラグ等の詳細情報に基づいた深いパケット解析訓練（ディープパケットインスペクション）が行えない。
  - パケット全項目やペイロードを含めるとデータ量が爆発的に増加し、LLMのコンテキスト長を超過してパースエラーや情報欠落が生じる。
- **解決アプローチ:**
  - LLMからの最終応答は **Structured Output (JSON形式)** でクイズ構造体のみを取得する。
  - **ディープパケットインスペクション (DPI) & 2段階チャンク処理 (Map-Reduce):**
    - Wireshark詳細ダンプ形式（`tshark -V -x` 相当の全レイヤーヘッダ詳細＋Hex/ASCIIペイロードダンプ）を抽出。
    - パケット群を複数のチャンクに分割し、各チャンクごとにLLMとやり取りしてペイロード・ヘッダの客観的事実を詳細に抽出（Map段階）。
    - 全チャンクの解析結果と全体トラフィック統計を統合し、深い解析能力を問う実践的なクイズを一括生成（Reduce段階）。
  - 取得したJSONデータに基づき、Python側で標準テンプレートを用いて完全な「インタラクティブHTML」または「Moodle向けAiken形式テキスト」を出力する。

## 3. システムアーキテクチャ・処理フロー

1. **PCAP Analysis & Deep Extraction:**
   - PCAPファイルを読み込み、`ProtocolManager` 経由で各プロトコルアナライザー（`parsers/`）を実行し全体統計（マクロ情報: IPペア、DNS/HTTP/TLS/SMB等）を抽出。
   - 同時に `tshark -V -x` 相当の形式でパケット全項目（レイヤーヘッダ詳細＋生ペイロードHex/ASCIIダンプ）を抽出。
   - パケット数およびテキスト長の上限に基づき、パケット詳細データを複数のチャンクに分割。
2. **Chunk-wise Deep Analysis (Map Phase):**
   - 各チャンクについて Ollama API を呼び出し、各パケットのヘッダフラグ・値やペイロード（平文文字列、コマンド、データ、エンコード等）に含まれる客観的事実を詳細に抽出した中間レポートを生成。
3. **Integrated Quiz Generation (Reduce Phase):**
   - 全チャンクのディープ解析レポートおよび全体マクロ統計サマリを統合。
   - `ollama.chat` を使用し、JSON Schema 形式で指定された問題数のクイズデータ構造を一括生成。
4. **Rendering & Export:**
   - 応答のJSONオブジェクトを検証・パース。
   - **HTML形式:** Tailwind CSS / Vanilla JS を埋め込んだSOC風ダークモードテンプレートにJSONデータを埋め込み、独立した1つのHTMLファイルを出力。
   - **Aiken形式:** Moodle等で直接インポート可能なテキストフォーマットに変換して出力。
   - **中間解析ログ:** 全チャンクの詳細解析結果や要約を保存しトレーサビリティを担保。

## 4. クイズデータ構造 (JSON Schema)

LLMへ要求する出力データフォーマットは以下の構造とします。

```json
{
  "title": "SOC演習クイズ",
  "description": "PCAP解析に基づく実践クイズ",
  "questions": [
    {
      "id": 1,
      "question": "問題文（例: パケット6のTCPペイロードに含まれる文字列はどれか）",
      "options": {
        "A": "選択肢1",
        "B": "選択肢2",
        "C": "選択肢3",
        "D": "選択肢4"
      },
      "answer": "A",
      "explanation": "詳細な解説（なぜそれが正解か、どのようなログ・プロトコル特性に基づくか）"
    }
  ]
}
```

## 5. 主要コンポーネント仕様

### 5.1. PCAP Analyzer & Protocol Parsers (`parsers/`)
- **アーキテクチャ:** Strategy パターン（プラグイン構造）を採用し、プロトコル解析ロジックをモジュール分離。
  - `BaseExtractor`: 各プロトコル抽出器が実装する抽象基底クラス (`name`, `can_extract`, `process_packet`, `format_summary`)。
  - `ProtocolManager`: 登録された各プロトコル抽出器を一括呼び出しし、集計サマリテキストを合成・生成。
- **標準対応プロトコル・抽出機能 (`parsers/`):**
  - `FlowExtractor`: Top Talkers (通信量の多いIPペア) およびパケットフローサンプル
  - `DNSExtractor`: DNS Query 名一覧
  - `HTTPExtractor`: HTTP リクエスト (Method, URI, Host, User-Agent)
  - `TLSExtractor`: TLS SNI (Server Name Indication)
  - `SMBExtractor`: SMB / SMB2 コマンド集計
  - `FTPExtractor`: FTP コマンド、応答コード、ログイン試行ユーザー名等
  - `SMTPExtractor`: SMTP コマンド、レスポンス、送信元/送信先メールアドレス等
  - `POP3Extractor`: POP3 コマンド、レスポンス、ログイン試行ユーザー名等
  - `IMAPExtractor`: IMAP コマンド、レスポンス、ログイン試行ユーザー名等
- **拡張性 (開閉原則):**
  - 新規プロトコル追加時は `BaseExtractor` を継承した独自クラスを `parsers/` 以下に作成し、`ProtocolManager` へ登録するだけでメイン処理の改修不要。

### 5.2. Deep Packet Inspector & Chunker (`deep_packet.py`)
- **パケット全項目・生ペイロード抽出:**
  - `tshark -r <pcap> -V -x` を実行し、全レイヤーのフィールドおよび Hex/ASCII ペイロードダンプを取得。
  - 各パケットを正規表現（`(?m)^(?=Frame \d+: )`）で個別のパケットブロックへ分割。
- **チャンク分割制御:**
  - 1チャンクあたりのパケット数（`chunk_size`、デフォルト: 15）および文字数上限（コンテキスト長保護）に基づき、パケット群を複数のチャンクへ自動分割。
- **2段階処理プロンプト・エンジン:**
  - **Map段階プロンプト (`templates/chunk_analysis_prompt.txt`):** 各チャンクの全パケット詳細・Hex/ASCIIペイロードから、ヘッダ項目（フラグ、TTL等）やペイロード内容（文字列、コマンド、データ）の客観的事実を抽出。
  - **Reduce段階プロンプト (`templates/quiz_prompt.txt`):** 全チャンクの中間レポート＋全体統計サマリを統合し、深いパケット解析能力を問うクイズをJSON Schema形式で生成。
- **客観的事実とハルシネーション防止の厳格化:**
  - パケットおよびペイロードに実際に存在する事実のみを問う問題設定。
  - 一般的な運用対応（端末隔離、エスカレーション等）の出題禁止を維持。

### 5.3. Exporter (`render_html`, `render_aiken`)
- **出力構造:**
  - デフォルトではPCAPファイル名から拡張子を除いた名前のディレクトリ（`-o` で変更可）を作成し、以下のファイルを出力。
    - `<PCAPベース名>.html`: HTML形式のクイズ (オプション `--html-only` / `--aiken-only` で制御)
    - `<PCAPベース名>_aiken.txt`: Aiken形式のクイズ
    - `summary.txt`: パケットの要約テキスト（全体サマリ＋チャンク別詳細解析レポート）
    - `prompt.txt`: モデルに与えた最終クイズ生成プロンプト
    - `response.json`: モデルが返した生のJSONデータ
- **HTML Render:** 
  - 外部テンプレートファイル (`templates/quiz_template.html`) を読み込み、クイズデータを埋め込んで出力。
  - インタラクティブ機能（選択肢のクリック判定、スコア集計、解説アコーディオン表示、再挑戦ボタン）。
  - シングルファイル（HTML内にCSS/JSを含む）および `assets/` 内のリソースを保持して動作。
- **Aiken Render:**
  - Aiken標準形式（問題文 -> A)〜D) -> ANSWER: X -> 空行）に準拠。

## 6. コマンドライン引数 (CLI) 仕様

```bash
pcap2quiz <pcap_file> [options]

Options:
  -m, --model MODEL           使用するOllamaモデル名 (デフォルト: gemma:4)
  -n, --num-questions INT     生成する問題数 (デフォルト: 10)
  -o, --output PATH           出力ディレクトリパス (デフォルト: PCAPベース名)
  --html-only                 HTML形式のクイズのみ出力
  --aiken-only                Aiken形式のクイズのみ出力
  --max-packets INT           解析する最大パケット数 (デフォルト: 500)
  --chunk-size INT            1チャンクあたりのパケット数 (デフォルト: 15)
  --prompt-template PATH      使用するクイズ生成プロンプトテンプレートファイルパス (デフォルト: templates/quiz_prompt.txt)
  --no-deep                   ディープ解析を行わず従来の表層サマリのみでクイズを生成
```

## 7. 今後の拡張・改善案
- [ ] クイズ難易度の指定オプション（Tier 1 初級 / Tier 2 中級など）
- [ ] Jinja2 等のテンプレートエンジン導入によるデザインカスタマイズ
- [ ] インシデントストーリー（攻撃シナリオ）を意識した問題構成プロンプトの調整
