import re
from pathlib import Path

from pcap2quiz.i18n import _, resolve_template_path
from pcap2quiz.llm import (
    call_ollama_json,
    get_stage_quiz_json_schema,
    load_and_format_prompt,
    normalize_questions,
)
from pcap2quiz.stats import run_tshark


MAX_SINGLE_PACKET_CHARS = 45000


def extract_deep_packets(pcap_path: str | Path) -> list[str]:
    """
    tshark -n -V -x を使用して、全パケットのフィールドおよび Hex/ASCII ペイロードダンプを抽出
    """
    raw_output = run_tshark(["-r", str(pcap_path), "-n", "-V", "-x"])
    if not raw_output.strip():
        return []

    # Frame \d+: でパケットごとに分割
    packets = re.split(r"(?m)^(?=Frame \d+: )", raw_output)
    result = []
    for pkt in packets:
        stripped = pkt.strip()
        if not stripped:
            continue
        if len(stripped) > MAX_SINGLE_PACKET_CHARS:
            stripped = (
                stripped[:MAX_SINGLE_PACKET_CHARS]
                + _("\n[... Payload dump truncated due to excessive length ...]")
            )
        result.append(stripped)
    return result


def chunk_packets(packets: list[str], chunk_size: int = 15, max_chars_per_chunk: int = 30000) -> list[list[str]]:
    """
    パケットリストをチャンクに分割する。
    1チャンクあたりのパケット数（chunk_size）および文字数上限（max_chars_per_chunk）を考慮。
    """
    chunks: list[list[str]] = []
    current_chunk: list[str] = []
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


def get_packet_range_str(packets_in_chunk: list[str]) -> str:
    """
    チャンクに含まれる最初と最後のフレーム番号範囲を取得
    """
    def extract_frame_num(pkt_str: str) -> str:
        m = re.search(r"Frame (\d+):", pkt_str)
        return m.group(1) if m else "?"

    if not packets_in_chunk:
        return "?"
    start_num = extract_frame_num(packets_in_chunk[0])
    end_num = extract_frame_num(packets_in_chunk[-1])
    if start_num == end_num:
        return f"Frame {start_num}"
    return f"Frame {start_num} - {end_num}"


def generate_chunk_quiz_with_ollama(
    packets_in_chunk: list[str],
    chunk_index: int,
    total_chunks: int,
    pcap_filename: str,
    macro_summary: str,
    model_name: str = "gemma:4",
    prompt_template_path: str | Path | None = None,
) -> dict:
    """
    単一チャンクのパケット詳細とマクロ統計サマリーを Ollama へ渡し、
    当該チャンクに基づくクイズ候補群と要約サマリーを JSON Schema で取得する
    """
    packet_range = get_packet_range_str(packets_in_chunk)
    packet_details = "\n\n" + ("=" * 40) + "\n\n"
    packet_details += "\n\n".join(packets_in_chunk)

    if prompt_template_path is None:
        prompt_template_path = resolve_template_path("chunk_quiz_prompt.txt")

    prompt = load_and_format_prompt(
        prompt_template_path,
        pcap_filename=pcap_filename,
        chunk_index=chunk_index,
        total_chunks=total_chunks,
        packet_range=packet_range,
        macro_summary=macro_summary,
        packet_details=packet_details,
    )

    print(
        _("[*] Generating quiz & summary from chunk {chunk_index}/{total_chunks} ({packet_range})...").format(
            chunk_index=chunk_index, total_chunks=total_chunks, packet_range=packet_range
        )
    )

    data = call_ollama_json(
        prompt=prompt,
        schema=get_stage_quiz_json_schema(),
        model_name=model_name,
        temperature=0.25,
        num_predict=4096,
        num_ctx=16384,
    )

    summary = str(data.get("summary", "")).strip()
    questions = normalize_questions(data.get("questions", []), source_label=packet_range)
    print(_("    -> Retrieved {count} quiz candidate(s).").format(count=len(questions)))

    return {
        "chunk_index": chunk_index,
        "packet_range": packet_range,
        "summary": summary,
        "questions": questions,
        "prompt": prompt,
    }


def count_packets_and_chunks(
    pcap_path: str | Path,
    chunk_size: int = 15,
    max_chars_per_chunk: int = 30000,
) -> tuple[list[str], list[list[str]]]:
    """
    tshark -n -V -x で全パケットを抽出し、指定条件でチャンク分割した結果を返す
    """
    print(_("[*] Extracting all packet details and raw payloads with tshark: {path}").format(path=pcap_path))
    packets = extract_deep_packets(pcap_path)
    if not packets:
        return [], []
    all_chunks = chunk_packets(packets, chunk_size=chunk_size, max_chars_per_chunk=max_chars_per_chunk)
    return packets, all_chunks


def run_deep_packet_pipeline(
    pcap_path: str | Path,
    pcap_filename: str,
    macro_summary: str,
    chunk_size: int = 15,
    max_chunks: int = 20,
    model_name: str = "gemma:4",
    chunk_prompt_template_path: str | Path | None = None,
) -> dict:
    """
    全パケット詳細抽出・チャンク分割（--max-chunks ガード付き）・チャンク別クイズ生成を実行
    """
    packets, all_chunks = count_packets_and_chunks(pcap_path, chunk_size=chunk_size)
    if not packets:
        print(_("[!] Failed to extract packet data."))
        return {
            "total_packets": 0,
            "total_chunks_detected": 0,
            "processed_chunks": 0,
            "chunk_results": [],
        }

    total_detected = len(all_chunks)
    print(
        _("[*] Extracted {packets} packet(s) -> {chunks} chunk(s) (max {chunk_size} packets per chunk)").format(
            packets=len(packets), chunks=total_detected, chunk_size=chunk_size
        )
    )

    chunks_to_process = all_chunks
    if max_chunks > 0 and total_detected > max_chunks:
        print(
            _(
                "[!] Warning: Total chunks ({total}) exceeds --max-chunks ({max_chunks}). "
                "Deep inspection will run only on the first {max_chunks} chunk(s) "
                "(overall statistics still cover all packets)."
            ).format(total=total_detected, max_chunks=max_chunks)
        )
        chunks_to_process = all_chunks[:max_chunks]

    total_to_process = len(chunks_to_process)
    chunk_results = []
    for idx, chunk in enumerate(chunks_to_process, 1):
        res = generate_chunk_quiz_with_ollama(
            chunk,
            chunk_index=idx,
            total_chunks=total_to_process,
            pcap_filename=pcap_filename,
            macro_summary=macro_summary,
            model_name=model_name,
            prompt_template_path=chunk_prompt_template_path,
        )
        chunk_results.append(res)

    return {
        "total_packets": len(packets),
        "total_chunks_detected": total_detected,
        "processed_chunks": total_to_process,
        "chunk_results": chunk_results,
    }
