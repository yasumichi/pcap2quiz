# pcap2quiz

`pcap2quiz` is a tool that performs adaptive traffic statistics and deep packet inspection (DPI) using `tshark`, and leverages LLMs (such as Gemma via Ollama) to automatically generate multiple-choice practice quizzes for SOC (Security Operations Center) analysts.

Supported output formats include **interactive HTML** that works directly in a browser (with automatic splitting based on the number of questions and an index page) and **Aiken-formatted text** that can be imported into LMS platforms such as Moodle.

---

## Key Features

- 🔍 **Adaptive `tshark` Statistical Analysis (2-Pass Statistics) & DPI**
  - **Pass 1 (`-z io,phs`)**: Extracts protocol hierarchy statistics for the entire PCAP and automatically identifies present layers and prominent application protocols.
  - **Pass 2 (Dynamic Statistics)**: Dynamically extracts Endpoints / Conversations (including filtered ones) and statistics specific to prominent application protocols (such as `dns_qr,tree`, `http,tree`, `http_req,tree`, `smb2,srt`, and `credentials`).
  - **Chunk-wise DPI (`tshark -V -x`)**: Splits full packet details and raw Hex/ASCII payloads into chunks, generating quiz candidates and summaries from each chunk using the macro statistics summary as shared context.
- 🤖 **Reliable Distributed Quiz Generation & Collection via Structured Output (JSON)**
  - Uses Ollama's JSON Schema structured output to collect fact-based question candidates from both the statistics phases and each packet chunk.
  - Supports a processing limit guard via `--max-chunks` and paginated part output via `--questions-per-file` (default: 10).
- 🛡️ **Objective Analysis & Anti-False-Positive Prompts**
  - Prevents jumping to conclusions about attacks; for normal traffic, creates practical questions testing the "basis for benign determination" and "protocol understanding".
  - Generates deep analytical questions grounded in concrete objective facts such as payload strings, commands, data, and header flags.
- 🎨 **SOC-Style Interactive HTML (with Pagination & Index Page)**
  - Dark-mode design with embedded Tailwind CSS. Displays a source badge on each question (e.g., `Protocol Statistics`, `Endpoints / Conversations`, `Frame 1 - 15`).
  - Includes instant answer grading on option click, explanation display, score tracking, and a retry feature.
  - When the number of questions exceeds `--questions-per-file`, automatically splits output into parts and generates an `index.html` table of contents page.
- 📝 **Moodle (Aiken Format) Support**
  - Also supports a text format that can be directly imported into quiz modules such as Moodle (output per part when split).

---

## Requirements

- Python 3.10 or higher
- [Wireshark / tshark](https://www.wireshark.org/) (Required for statistics extraction and detailed packet/payload analysis)
- [Ollama](https://ollama.com/) (Local LLM server)
  - Example models: `gemma:4`, `gemma2`, etc.

### Required Python Packages
- `ollama`

---

## Installation

```bash
# Move to the repository root
cd pcap2quiz

# Standard installation
pip install .

# For development (editable mode: code changes take effect immediately)
pip install -e .
```

> **Note:** To run packet analysis, `tshark` (Wireshark) must be installed on your system.

---

## Usage

### Basic Example

```bash
pcap2quiz sample.pcap
```

When executed, a `sample/` directory (named after the PCAP file without its extension) is automatically created by default, and the following files are generated:

- When the number of questions is less than or equal to `--questions-per-file` (default: 10):
  - `sample/sample.html` (Interactive HTML quiz)
  - `sample/sample_aiken.txt` (Aiken-formatted text for Moodle)
- When the number of questions exceeds `--questions-per-file`:
  - `sample/index.html` (Part list index page)
  - `sample/sample_part01.html`, `sample/sample_part02.html`, ...
  - `sample/sample_part01_aiken.txt`, `sample/sample_part02_aiken.txt`, ...
- Traceability files:
  - `sample/summary.txt` (`tshark` statistics & generated summaries from each phase)
  - `sample/prompts/` (Prompts sent to the LLM in each phase)
  - `sample/response.json` (Collected and consolidated quiz JSON)

---

### Command-Line Arguments (Options)

```bash
pcap2quiz <pcap_file> [options]
```

| Option | Short | Default | Description |
| :--- | :--- | :--- | :--- |
| `--model` | `-m` | `gemma:4` | Ollama model name to use |
| `--num-questions` | `-n` | `None` (Auto) | Target upper limit on the number of generated questions (collects all candidates if omitted) |
| `--output` | `-o` | PCAP basename | Output directory path |
| `--locale` | `-l` | Follows env vars | Locale for UI, messages, and prompts (e.g., `C`, `ja`) |
| `--html-only` | | `False` | Output HTML format quizzes only |
| `--aiken-only` | | `False` | Output Aiken format quizzes only |
| `--chunk-size` | | `15` | Number of packets per chunk |
| `--max-chunks` | | `20` | Maximum number of chunks for detailed inspection (`0` for unlimited) |
| `--questions-per-file` | | `10` | Maximum number of questions per file (`0` to disable splitting) |
| `--stats-top-n` | | `30` | Top N entries to output per table such as Endpoints / Conversations |
| `--protocol-threshold` | | `1.0` | Minimum protocol share `[%]` to extract detailed statistics |
| `--no-deep` | | `False` | Skip packet chunk analysis and generate quizzes from statistics phases only |
| `--count-only` (`--dry-run`) | | `False` | Count extracted packets and total chunks without calling the LLM |
| `--protocol-prompt` | | Default template | Prompt template path for protocol statistics |
| `--flow-prompt` | | Default template | Prompt template path for Endpoints / Conversations |
| `--chunk-prompt` | | Default template | Prompt template path for packet chunks |

---

### Examples

#### 1. Generate quizzes from all chunks according to packet volume (auto-split every 10 questions)
```bash
pcap2quiz capture.pcap -m gemma:4 --max-chunks 0
```

#### 2. Cap total questions at 12 and output into a single file
```bash
pcap2quiz capture.pcap -n 12 --questions-per-file 0
```

#### 3. Quickly generate quizzes from statistics only (skip DPI chunk analysis)
```bash
pcap2quiz capture.pcap --no-deep
```

---

## Documentation

- [`AGENTS.md`](AGENTS.md): Design/development specification and architecture details
- [`history.md`](history.md): Changelog
