import re
import subprocess
import sys
from pathlib import Path
import ollama


def extract_deep_packets(pcap_path, max_packets=500):
    """
    tshark -V -x を使用して、全レイヤーのフィールドおよび Hex/ASCII ペイロードダンプを抽出
    """
    cmd = ["tshark", "-r", str(pcap_path), "-c", str(max_packets), "-V", "-x"]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
    except FileNotFoundError:
        print("[!] tshark コマンドが見つかりません。Wireshark/tshark がインストールされているか確認してください。")
        sys.exit(1)
    except subprocess.CalledProcessError as e:
        print(f"[!] tshark の実行に失敗しました: {e.stderr}")
        sys.exit(1)

    raw_output = result.stdout
    if not raw_output.strip():
        return []

    # Frame \d+: でパケットごとに分割
    packets = re.split(r'(?m)^(?=Frame \d+: )', raw_output)
    return [p.strip() for p in packets if p.strip()]


def chunk_packets(packets, chunk_size=15, max_chars_per_chunk=30000):
    """
    パケットリストをチャンクに分割する。
    1チャンクあたりのパケット数（chunk_size）および文字数上限（max_chars_per_chunk）を考慮。
    """
    chunks = []
    current_chunk = []
    current_chars = 0

    for pkt in packets:
        pkt_len = len(pkt)
        if current_chunk and (len(current_chunk) >= chunk_size or (current_chars + pkt_len > max_chars_per_chunk)):
            chunks.append(current_chunk)
            current_chunk = [pkt]
            current_chars = pkt_len
        else:
            current_chunk.append(pkt)
            current_chars += pkt_len

    if current_chunk:
        chunks.append(current_chunk)

    return chunks


def get_packet_range_str(chunk_packets):
    """
    チャンクに含まれる最初のパケットと最後のパケットの番号を取得
    """
    def extract_frame_num(pkt_str):
        m = re.search(r'Frame (\d+):', pkt_str)
        return m.group(1) if m else "?"

    if not chunk_packets:
        return "?"
    start_num = extract_frame_num(chunk_packets[0])
    end_num = extract_frame_num(chunk_packets[-1])
    return f"Frame {start_num} - {end_num}"


def sanitize_chunk_report(report_text):
    """
    LLMが中間レポートで誤って出力した生Hexダンプの長大な繰り返しを除去・要約し、
    テキストの肥大化・コンテキストトークン枯渇を防止する
    """
    cleaned_lines = []
    hex_streak = 0
    for line in report_text.splitlines():
        # '0010  08 00 06 04...' のような Wireshark Hex ダンプ行を検知
        if re.match(r'^\s*[0-9a-fA-F]{4}\s+[0-9a-fA-F]{2}\s+', line):
            hex_streak += 1
            if hex_streak <= 2:
                cleaned_lines.append(line)
            elif hex_streak == 3:
                cleaned_lines.append("  [... 冗長な生Hexダンプ行を省略 ...]")
        else:
            hex_streak = 0
            cleaned_lines.append(line)
    return "\n".join(cleaned_lines)


def analyze_chunk_with_ollama(
    chunk_packets,
    chunk_index,
    total_chunks,
    pcap_filename,
    model_name="gemma:4",
    prompt_template_path=None
):
    """
    Ollama を呼び出して、単一チャンク（ヘッダ全項目＋生ペイロード）の詳細事実解析レポートを生成（Map Phase）
    """
    packet_range = get_packet_range_str(chunk_packets)
    packet_details = "\n\n" + ("=" * 40) + "\n\n"
    packet_details += "\n\n".join(chunk_packets)

    if prompt_template_path is None:
        prompt_template_path = Path(__file__).parent / "templates" / "chunk_analysis_prompt.txt"

    with open(prompt_template_path, "r", encoding="utf-8") as f:
        template_text = f.read()

    prompt = template_text.format(
        pcap_filename=pcap_filename,
        chunk_index=chunk_index,
        total_chunks=total_chunks,
        packet_range=packet_range,
        packet_details=packet_details
    )

    print(f"[*] チャンク {chunk_index}/{total_chunks} ({packet_range}) を Ollama ({model_name}) でディープ解析中...")

    response = ollama.chat(
        model=model_name,
        messages=[{"role": "user", "content": prompt}],
        options={
            "temperature": 0.2,
            "num_predict": 4096,
            "num_ctx": 16384,
        }
    )

    raw_content = response['message']['content']
    sanitized_content = sanitize_chunk_report(raw_content)
    return sanitized_content, packet_range


def run_deep_packet_pipeline(
    pcap_path,
    pcap_filename,
    max_packets=500,
    chunk_size=15,
    model_name="gemma:4",
    chunk_prompt_template_path=None
):
    """
    ディープパケット抽出・チャンク分割・Map解析の一連の処理を実行
    """
    print(f"[*] tshark による全項目・生ペイロード抽出中: {pcap_path} (最大 {max_packets} パケット)")
    packets = extract_deep_packets(pcap_path, max_packets=max_packets)
    if not packets:
        print("[!] パケットデータを抽出できませんでした。")
        return ""

    chunks = chunk_packets(packets, chunk_size=chunk_size)
    total_chunks = len(chunks)
    print(f"[*] 抽出パケット数: {len(packets)} -> {total_chunks} 個のチャンクに分割 (1チャンク最大 {chunk_size} パケット)")

    chunk_reports = []
    for idx, chunk in enumerate(chunks, 1):
        report_content, pkt_range = analyze_chunk_with_ollama(
            chunk,
            chunk_index=idx,
            total_chunks=total_chunks,
            pcap_filename=pcap_filename,
            model_name=model_name,
            prompt_template_path=chunk_prompt_template_path
        )
        chunk_header = f"\n### [チャンク {idx}/{total_chunks} ({pkt_range}) 詳細パケット・ペイロード解析レポート]\n"
        chunk_reports.append(chunk_header + report_content.strip())

    return "\n\n".join(chunk_reports)
