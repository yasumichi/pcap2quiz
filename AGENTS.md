# AGENTS.md - pcap2quiz 設計・開発仕様書

## 1. 概要
`pcap2quiz` は、PCAPファイルから `tshark` を用いてネットワークトラフィック統計およびパケット詳細を解析・要約し、LLM（Ollama経由の Gemma 等）を活用して SOC（Security Operations Center）アナリスト向けの選択式クイズ（HTML形式 / Aiken形式）を自動生成するツールです。

## 2. 目的・解決する課題
- **現状の課題:**
  - LLM へ直接 HTML 出力させると Markdown コードブロックや不要な解説が混入し、正常な HTML ファイルが生成されない。
  - 単一セッションで全パケット解析結果から一括出題する方式では、パケット量が増えるとコンテキスト長を超過するため `--max-packets` による切り捨てが必要だった。
  - 固定的な PyShark パーサーでは、プロトコル構成や L2〜L4 の全体統計（Protocol Hierarchy / Endpoints / Conversations）からの網羅的な出題や、PCAP の特性に応じた柔軟なアプリ層統計抽出が行いにくい。
  - 大規模 PCAP から多数の良問が得られた場合、1ファイル・固定問数に押し込めると問題品質の劣化や演習負担の増大を招く。
- **解決アプローチ:**
  - **Structured Output (JSON形式):** すべての LLM 応答を JSON Schema で構造化し、`summary`（要点要約）と `questions`（クイズ配列）を安定取得する。
  - **適応型 `tshark` 統計抽出 (2-Pass Statistics):**
    - Pass 1 で `tshark -z io,phs`（プロトコル階層統計）を取得し、存在するレイヤーおよび顕著なアプリケーションプロトコルを特定。
    - Pass 2 で `endpoints` / `conv` および顕著なプロトコル固有統計（`dns,tree`, `http_req,tree`, `smb2,srt`, `credentials` 等）を動的に一括抽出する（`pyshark` 依存を廃止し `tshark` へ完全置換）。
  - **分散クイズ生成 & 収集 (Distributed Generation & Collection):**
    - マクロ視点（プロトコル統計 / Endpoints・Conversations）とミクロ視点（パケット詳細チャンク）のそれぞれから「クイズ候補＋サマリー」を段階的に生成・収集する。
    - マクロ統計から得たサマリーを全パケットチャンクへ共通コンテキストとして渡すことで、チャンク境界を越えた文脈補完を実現する。
    - `--max-packets` を廃止して PCAP 全体を対象とし、LLM 呼び出し回数の安全弁として `--max-chunks` を導入する。
  - **分割エクスポート (`--questions-per-file`):**
    - パケット量に応じた自然な問題数を収集し、`--questions-per-file`（デフォルト: 10）単位で HTML / Aiken ファイルを分割出力する。

---

## 3. システムアーキテクチャ・処理フロー

```text
[PCAP File]
   │
   ├─▶ 1. Adaptive Statistics (tshark 2-Pass)
   │      ├─ Pass 1: -z io,phs (全体プロトコル階層)
   │      └─ Pass 2: endpoints / conv + 目立つアプリプロトコル統計
   │
   ├─▶ 2. Macro Quiz & Summary Generation (Ollama JSON)
   │      ├─ [Phase 2a] プロトコル統計 ──▶ (クイズ候補 + プロトコルサマリー)
   │      └─ [Phase 2b] Endpoints/Conv ──▶ (クイズ候補 + 通信フローサマリー)
   │
   ├─▶ 3. Micro Chunk-wise DPI & Quiz Generation (Ollama JSON)
   │      ├─ tshark -V -x (全パケット抽出・チャンク分割 / --max-chunks で上限ガード)
   │      └─ 各チャンク + [Phase 2a/2b サマリー] ──▶ (クイズ候補 + チャンクサマリー)
   │
   └─▶ 4. Collection & Paginated Export
          ├─ 全クイズ候補を収集・整理（-n 指定時のみ上限絞り込み）
          └─ --questions-per-file (デフォルト: 10) ごとに HTML / Aiken 分割出力
```

1. **Adaptive Statistics Extraction (`tshark` 2-Pass):**
   - **Pass 1:** `tshark -r <pcap> -n -q -z io,phs` を実行し、プロトコル階層・フレーム数・バイト数・占有率を抽出。
   - **Pass 2:** Pass 1 の結果に基づき、トラフィックが確認されたレイヤー（`eth`, `ip`, `ipv6`, `tcp`, `udp` 等）の `endpoints` / `conv`、および顕著なアプリケーションプロトコル（閾値以上）に対応した `-z` 統計（およびフィルタ付き `conv`）を動的に指定して抽出。
   - 空テーブルを除外し、通信量降順ソートおよび上位 N 件へのトリミングを実施して LLM コンテキスト肥大化を防止。
2. **Macro Quiz & Summary Generation:**
   - **プロトコル統計フェーズ:** Pass 1/2 のプロトコル階層・アプリ統計を LLM へ渡し、プロトコル構成やアプリ層統計に基づくクイズ候補とサマリーを生成。
   - **Endpoints / Conversations フェーズ:** `endpoints` / `conv` 統計を LLM へ渡し、通信量・主要ホスト・会話ペアに基づくクイズ候補とサマリーを生成。
3. **Chunk-wise DPI & Quiz Generation:**
   - `--no-deep` 未指定時、`tshark -r <pcap> -n -V -x`（`-c` 制限なし）で全パケット詳細と Hex/ASCII ペイロードを抽出。
   - `chunk_size`（デフォルト: 15）および文字数上限（デフォルト: 30,000文字）でチャンク分割。
   - チャンク総数が `--max-chunks`（デフォルト: 20、0 で無制限）を超える場合は警告を出力し、上限チャンク数まで解析を実行。
   - 各チャンクに対して「ステップ 2 で生成されたサマリー（プロトコルサマリー＋通信フローサマリー）」と「当該チャンクのパケット詳細」を渡し、クイズ候補（0 問も許容）とチャンクサマリーを生成。
4. **Collection & Paginated Export:**
   - ステップ 2 およびステップ 3 で得られた全クイズ候補を収集（`-n` 未指定時は全件採用、`-n` 指定時は重要度・バランスを考慮して上限数へ選抜）。
   - `--questions-per-file`（デフォルト: 10、0 で単一ファイル）に基づき問題を分割し、HTML / Aiken ファイルを出力。複数パートに分かれた場合は一覧用 `index.html` も出力。
   - 各種統計テキスト、各フェーズのサマリー、使用プロンプト、収集後 JSON を保存しトレーサビリティを担保。

---

## 4. クイズデータ構造 (JSON Schema)

### 4.1. 中間生成用スキーマ（統計フェーズ・各チャンクでの LLM 応答）

各解析ステップでは `summary` と `questions` の双方を Structured Output で取得します。出題に値する客観的事実が乏しいチャンクでは `questions` を空配列 `[]` とすることを許容します。

```json
{
  "summary": "このデータ範囲から確認できた通信傾向・特徴の簡潔な要約（3〜5行程度）",
  "questions": [
    {
      "question": "問題文（例: パケット6のTCPペイロードに含まれる文字列はどれか）",
      "options": {
        "A": "選択肢1",
        "B": "選択肢2",
        "C": "選択肢3",
        "D": "選択肢4"
      },
      "answer": "A",
      "explanation": "詳細な解説（根拠となるパケット番号・統計値・プロトコル特性に基づく2〜3文の説明）"
    }
  ]
}
```

### 4.2. 最終集約・出力用データ構造（`response.json` / HTML 埋め込み用）

収集・採番後に保存およびレンダリングされる最終構造です。各問題に出題元メタデータ（`source`）を付与します。

```json
{
  "title": "SOC演習クイズ",
  "description": "sample.pcap の解析事実に基づき、トラフィック統計・パケット解析能力・プロトコル理解を評価するための選択式クイズです。",
  "questions": [
    {
      "id": 1,
      "source": "Protocol Statistics",
      "question": "プロトコル階層統計において、全フレーム中で最も占有率が高いアプリケーションプロトコルはどれか。",
      "options": {
        "A": "HTTP",
        "B": "DNS",
        "C": "SMB2",
        "D": "TLS"
      },
      "answer": "A",
      "explanation": "io,phs 統計において HTTP フレームが全通信の 48.2% を占めており、最多となっています。"
    }
  ]
}
```

---

## 5. 主要コンポーネント仕様

### 5.1. Adaptive `tshark` Statistics Extractor (`stats.py`)
旧 `parsers/`（`pyshark` ベース）に代わり、`tshark` の統計エンジンを活用した 2 パス解析モジュールを提供します。

- **Pass 1 (`extract_protocol_hierarchy`):**
  - `tshark -r <pcap> -n -q -z io,phs` を実行し、プロトコル階層テーブルと各プロトコルのフレーム数・バイト数・占有率を抽出。
- **Pass 2 (`extract_detailed_stats`):**
  - Pass 1 の解析結果から以下を動的選択して取得：
    - **レイヤー別 Endpoints / Conversations:** 出現が確認された `eth`, `ip`, `ipv6`, `tcp`, `udp` 等に対する `-z endpoints,<type>` および `-z conv,<type>`。
    - **目立つアプリケーションプロトコル統計:** 閾値（`--protocol-threshold`、デフォルト: 総フレームの 1.0% 以上）を超えたプロトコルに対する専用統計：
      - `dns`: `-z dns,tree`, `-z dns_qr,tree`（および `conv,udp,dns` / 補助クエリ名集計）
      - `http`: `-z http,tree`, `-z http_req,tree`, `-z http_srv,tree`, `-z conv,tcp,http`
      - `http2`: `-z http2,tree`, `-z conv,tcp,http2`
      - `dhcp` / `bootp`: `-z dhcp,stat`
      - `smb` / `smb2`: `-z smb,srt`, `-z smb,sids` / `-z smb2,srt`
      - `icmp` / `icmpv6`: `-z icmp,srt` / `-z icmpv6,srt`
      - `ftp` / `smtp` / `pop` / `imap` / `http`（認証通信含む場合）: `-z credentials`
      - 専用 `-z <proto>,tree` が存在しない顕著なプロトコル（`tls`, `ssh`, `arp` 等）: フィルタ付き Conversations（例: `-z conv,tcp,tls`）および必要に応じた `tshark -Y <proto> -T fields` 補助集計（例: TLS SNI）。
- **整形・肥大化防止:**
  - データ行が 0 件の空テーブルを自動除外。
  - `endpoints` / `conv` は通信量（Frames/Packets）降順でソートし、上位 `--stats-top-n`（デフォルト: 30）件に制限（超過時は全件数と省略注記を付与）。

### 5.2. Deep Packet Inspector & Distributed Quiz Engine (`deep_packet.py`)
- **全パケット詳細抽出:**
  - `tshark -r <pcap> -n -V -x`（`-c` 制限なし）で全レイヤーフィールドおよび Hex/ASCII ダンプを取得し、`(?m)^(?=Frame \d+: )` で分割。
- **チャンク分割と安全弁 (`--max-chunks`):**
  - `chunk_size`（デフォルト: 15）および `max_chars_per_chunk`（デフォルト: 30,000）で分割。
  - 総チャンク数が `--max-chunks`（デフォルト: 20、`0` で無制限）を超過した場合、警告ログを出力して先頭 `--max-chunks` チャンクのみを処理（マクロ統計は PCAP 全体のまま保持）。
- **段階別プロンプトテンプレート (`templates/<locale>/`):**
  - `templates/<locale>/protocol_stats_prompt.txt`: プロトコル統計用（クイズ候補＋プロトコルサマリー生成）
  - `templates/<locale>/flow_stats_prompt.txt`: Endpoints / Conversations 統計用（クイズ候補＋通信フローサマリー生成）
  - `templates/<locale>/chunk_quiz_prompt.txt`: パケットチャンク用（マクロサマリー群＋チャンク詳細 → クイズ候補＋チャンクサマリー生成）
  - `templates/<locale>/select_quiz_prompt.txt`（`-n` 指定時等）: 収集候補から重複排除・バランス調整の上で指定問数を選抜。
  - ロケール別ディレクトリ（`C`, `ja` 等）から解決し、未存在時は `C` へフォールバックする。
- **客観的事実とハルシネーション防止の厳格化:**
  - パケットおよび統計出力に実際に存在する事実のみを問う問題設定。
  - 正常トラフィックに対する攻撃の決めつけ禁止、一般的な SOC 運用対応（端末隔離、エスカレーション等）の出題禁止を全プロンプトで継承。

### 5.3. Collector & Exporter (`cli.py`, `render_html`, `render_aiken`)
- **出力構造:**
  - 出力ディレクトリ（デフォルト: PCAP ベース名、`-o` で変更可）に以下を出力：
    - **クイズファイル（分割出力対応）:**
      - 収集問題数が `--questions-per-file`（デフォルト: 10、`0` で分割無効）以下の場合：
        - `<PCAPベース名>.html` / `<PCAPベース名>_aiken.txt`
      - 収集問題数が `--questions-per-file` を超える場合：
        - `<PCAPベース名>_part01.html`, `<PCAPベース名>_part02.html`, ...
        - `<PCAPベース名>_part01_aiken.txt`, `<PCAPベース名>_part02_aiken.txt`, ...
        - `index.html`（HTML 出力時、全パートへのリンクと各パートの問題数・出題ソース概要を表示する目次ページ）
    - **トレーサビリティ用ファイル:**
      - `summary.txt`: 整形済み `tshark` 統計情報 ＋ 各フェーズ（プロトコル統計・Endpoints/Conv・各チャンク）で生成されたサマリー統合テキスト
      - `prompts/`: 各フェーズで LLM に渡したプロンプト群
      - `response.json`: 収集・統合された全クイズデータ JSON
- **HTML Render:**
  - `templates/<locale>/quiz_template.html` をベースに、各問題カードへ `source` バッジ（例: `Protocol Statistics`, `Endpoints / Conversations`, `Frame 1 - 15`、英語固定）を表示可能にする。
  - 複数パート分割時は目次ページ `index.html`（`templates/<locale>/index_template.html`）を生成し、各パートからも目次へ戻れる導線を提供。
  - オフライン動作用 `assets/` コピー仕様を維持。
- **Aiken Render:**
  - パートごとに Aiken 標準形式（問題文 -> A)〜D) -> ANSWER: X -> 空行）で出力。

### 5.4. 国際化 (i18n) (`i18n.py`)
- **メッセージ翻訳 (`gettext`):**
  - Python 標準の `gettext` を使用し、ソースコード上の基準文字列（C ロケール＝英語）を `locales/<locale>/LC_MESSAGES/pcap2quiz.mo` で翻訳する（デフォルト・フォールバックは `C`）。
- **ロケール解決の優先順位:**
  1. CLI オプション `--locale`（例: `C`, `ja`, `ja_JP.UTF-8`）
  2. 環境変数（`LC_ALL` → `LC_MESSAGES` → `LANG`）
  3. システムロケール（`locale.getlocale()`）
  4. デフォルト `C`
- **正規化ルール:**
  - `ja*`（`ja`, `ja_JP`, `ja_JP.UTF-8` 等）は `ja` に正規化。
  - `C`, `POSIX`, `en*`, その他未対応ロケールは `C` に正規化。
- **テンプレート解決:**
  - `templates/<locale>/<filename>` を優先し、存在しない場合は `templates/C/<filename>` へフォールバック。`--protocol-prompt` / `--flow-prompt` / `--chunk-prompt` で直接パス指定された場合はそれを優先。

---

## 6. コマンドライン引数 (CLI) 仕様

```bash
pcap2quiz <pcap_file> [options]

Options:
  -m, --model MODEL             使用するOllamaモデル名 (デフォルト: gemma:4)
  -n, --num-questions INT       生成問題数の上限目安 (デフォルト: なし / パケット量に応じ自動収集)
  -o, --output PATH             出力ディレクトリパス (デフォルト: PCAPベース名)
  --locale LOCALE               出力・UI・プロンプトのロケール (例: C, ja / デフォルト: 環境設定に従う)
  --html-only                   HTML形式のクイズのみ出力
  --aiken-only                  Aiken形式のクイズのみ出力
  --chunk-size INT              1チャンクあたりのパケット数 (デフォルト: 15)
  --max-chunks INT              詳細解析する最大チャンク数 (デフォルト: 20, 0で無制限)
  --questions-per-file INT      1ファイルあたりの最大問題数 (デフォルト: 10, 0で分割なし)
  --stats-top-n INT             Endpoints/Conversations 等の各テーブル上位出力件数 (デフォルト: 30)
  --protocol-threshold FLOAT    詳細統計を取得するプロトコル最小占有率[%] (デフォルト: 1.0)
  --no-deep                     パケットチャンク解析を行わず統計フェーズのみからクイズを生成
  --count-only, --dry-run       LLMを呼び出さず、抽出パケット数と総チャンク数の計算のみを実行
  --protocol-prompt PATH        プロトコル統計用プロンプトテンプレートパス
  --flow-prompt PATH            Endpoints/Conversations用プロンプトテンプレートパス
  --chunk-prompt PATH           パケットチャンク用プロンプトテンプレートパス
```

---

## 7. 廃止・移行事項（v2.x → v3.0）
- `pyshark` 依存および `pcap2quiz/parsers/` モジュールを廃止し、`tshark` ベースの `stats.py` へ完全移行。
- `cli.py` の Python 3.12+ / 3.14 向け `asyncio` 互換ワークアラウンドを削除。
- `--max-packets` オプションを廃止し、`--max-chunks` によるチャンク数上限ガードへ移行。
- `--prompt-template` / `--chunk-prompt-template` を段階別テンプレートオプション（`--protocol-prompt`, `--flow-prompt`, `--chunk-prompt`）へ整理。

## 8. 今後の拡張・改善案
- [ ] パケットチャンク解析・出題の並列実行（共通マクロサマリー参照型のため独立実行可能）
- [ ] 上限超過時のチャンクサンプリング戦略選択（`--chunk-sampling head|uniform`）
- [ ] クイズ難易度の指定オプション（Tier 1 初級 / Tier 2 中級など）
- [ ] Jinja2 等のテンプレートエンジン導入によるデザインカスタマイズ
