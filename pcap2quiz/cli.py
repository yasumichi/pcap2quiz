import argparse
import html as html_lib
import json
import re
import shutil
import sys
from pathlib import Path

from pcap2quiz.deep_packet import count_packets_and_chunks, run_deep_packet_pipeline
from pcap2quiz.i18n import _, resolve_template_path, set_locale
from pcap2quiz.llm import (
    call_ollama_json,
    get_selection_json_schema,
    get_stage_quiz_json_schema,
    load_and_format_prompt,
    normalize_questions,
)
from pcap2quiz.stats import extract_tshark_statistics


def generate_stats_quiz_with_ollama(
    template_path: Path,
    format_kwargs: dict,
    source_label: str,
    stage_title: str,
    model_name: str = "gemma:4",
) -> tuple[str, list[dict], str]:
    """
    統計データ（プロトコル統計 または Endpoints/Conversations）から
    クイズ候補と要約サマリーを Ollama で生成する
    """
    print(
        _("[*] [{stage_title}] Generating quiz & summary with Ollama ({model_name})...").format(
            stage_title=stage_title, model_name=model_name
        )
    )
    prompt = load_and_format_prompt(template_path, **format_kwargs)
    data = call_ollama_json(
        prompt=prompt,
        schema=get_stage_quiz_json_schema(),
        model_name=model_name,
        temperature=0.25,
        num_predict=4096,
        num_ctx=16384,
    )
    summary = str(data.get("summary", "")).strip()
    questions = normalize_questions(data.get("questions", []), source_label=source_label)
    print(_("    -> Retrieved {count} quiz candidate(s).").format(count=len(questions)))
    return summary, questions, prompt


def deduplicate_questions(questions: list[dict]) -> list[dict]:
    """
    問題文の完全・空白正規化ベースでの重複候補を除外する
    """
    seen: set[str] = set()
    unique: list[dict] = []
    for q in questions:
        norm = re.sub(r"\s+", "", q["question"]).lower()
        if norm and norm not in seen:
            seen.add(norm)
            unique.append(q)
    return unique


def select_questions_with_ollama(
    candidates: list[dict],
    num_questions: int,
    pcap_filename: str,
    model_name: str = "gemma:4",
) -> tuple[list[dict], str]:
    """
    -n 指定時、収集された全候補からバランスと重複を考慮して上位 num_questions 問を選抜する
    """
    print(
        _("[*] Selecting up to {num_questions} question(s) from {count} candidate(s) ({model_name})...").format(
            num_questions=num_questions, count=len(candidates), model_name=model_name
        )
    )
    compact_candidates = [
        {
            "index": idx,
            "source": q.get("source", ""),
            "question": q["question"],
            "explanation": q["explanation"],
        }
        for idx, q in enumerate(candidates)
    ]

    template_path = resolve_template_path("select_quiz_prompt.txt")
    prompt = load_and_format_prompt(
        template_path,
        pcap_filename=pcap_filename,
        num_questions=num_questions,
        candidate_count=len(candidates),
        candidates_json=json.dumps(compact_candidates, ensure_ascii=False, indent=2),
    )

    data = call_ollama_json(
        prompt=prompt,
        schema=get_selection_json_schema(),
        model_name=model_name,
        temperature=0.1,
        num_predict=2048,
        num_ctx=16384,
    )

    raw_indices = data.get("selected_indices", [])
    selected_indices: list[int] = []
    seen: set[int] = set()
    if isinstance(raw_indices, list):
        for idx in raw_indices:
            if isinstance(idx, int) and 0 <= idx < len(candidates) and idx not in seen:
                seen.add(idx)
                selected_indices.append(idx)
                if len(selected_indices) >= num_questions:
                    break

    # LLMの返却数が不足した場合は残りを先頭から補完
    if len(selected_indices) < num_questions:
        for idx in range(len(candidates)):
            if idx not in seen:
                seen.add(idx)
                selected_indices.append(idx)
                if len(selected_indices) >= num_questions:
                    break

    selected = [candidates[i] for i in selected_indices]
    return selected, prompt


def render_html(quiz_data: dict, index_link_html: str = "", template_path: Path | None = None) -> str:
    """
    クイズデータからダークモードスタイルのインタラクティブHTMLを生成
    """
    if template_path is None:
        template_path = resolve_template_path("quiz_template.html")

    title = html_lib.escape(quiz_data.get("title", _("SOC Training Quiz")))
    description = html_lib.escape(quiz_data.get("description", _("Practical quiz based on PCAP analysis")))
    questions_json = json.dumps(quiz_data.get("questions", []), ensure_ascii=False)
    questions_json = questions_json.replace("</", "<\\/")

    with open(template_path, "r", encoding="utf-8") as f:
        html_template = f.read()

    return (
        html_template
        .replace("{title}", title)
        .replace("{description}", description)
        .replace("{index_link_html}", index_link_html)
        .replace("{questions_json}", questions_json)
    )


def render_index_html(
    title: str,
    description: str,
    total_questions: int,
    parts_meta: list[dict],
    template_path: Path | None = None,
) -> str:
    """
    複数パート分割出力時の目次ページ (index.html) を生成
    """
    if template_path is None:
        template_path = resolve_template_path("index_template.html")

    parts_json = json.dumps(parts_meta, ensure_ascii=False).replace("</", "<\\/")
    with open(template_path, "r", encoding="utf-8") as f:
        index_template = f.read()

    return (
        index_template
        .replace("{title}", html_lib.escape(title))
        .replace("{description}", html_lib.escape(description))
        .replace("{total_questions}", str(total_questions))
        .replace("{total_parts}", str(len(parts_meta)))
        .replace("{parts_json}", parts_json)
    )


def render_aiken(quiz_data: dict) -> str:
    """
    クイズデータから Moodle 等にインポート可能な Aiken 形式テキストを生成
    """
    lines = []
    questions = quiz_data.get("questions", [])

    for q in questions:
        lines.append(q.get("question", ""))
        options = q.get("options", {})
        for key in ["A", "B", "C", "D"]:
            if key in options:
                lines.append(f"{key}) {options[key]}")
        answer = q.get("answer", "A").upper()
        lines.append(f"ANSWER: {answer}")
        lines.append("")

    return "\n".join(lines)


def split_questions(questions: list[dict], questions_per_file: int) -> list[list[dict]]:
    """
    指定された1ファイルあたり最大問題数に基づき問題リストを分割する
    """
    if questions_per_file <= 0 or len(questions) <= questions_per_file:
        return [questions]
    return [
        questions[i : i + questions_per_file]
        for i in range(0, len(questions), questions_per_file)
    ]


def copy_assets(output_dir: Path) -> None:
    """
    HTML オフライン動作用の assets/ ディレクトリを出力先へコピーする
    """
    script_dir = Path(__file__).parent.resolve()
    src_assets = script_dir / "assets"
    dest_assets = output_dir / "assets"
    if src_assets.exists():
        dest_assets.mkdir(exist_ok=True)
        for item in src_assets.iterdir():
            if item.is_file():
                shutil.copy2(item, dest_assets / item.name)


def main():
    pre_parser = argparse.ArgumentParser(add_help=False)
    pre_parser.add_argument("-l", "--locale", default=None)
    pre_args, _remaining = pre_parser.parse_known_args()
    set_locale(pre_args.locale)

    parser = argparse.ArgumentParser(
        description=_(
            "PCAP SOC Quiz Generator (tshark adaptive stats + distributed chunk generation + Ollama JSON Output)"
        )
    )
    parser.add_argument("pcap", help=_("Path to the target PCAP file"))
    parser.add_argument("-m", "--model", default="gemma:4", help=_("Ollama model name to use (default: gemma:4)"))
    parser.add_argument(
        "-n", "--num-questions", type=int, default=None,
        help=_("Target maximum number of generated questions (default: none / auto-collected based on packet volume)")
    )
    parser.add_argument(
        "-o", "--output",
        help=_("Output directory path (default: PCAP filename without extension)")
    )
    parser.add_argument(
        "-l", "--locale", default=None,
        help=_("Locale for UI, messages, and prompts (e.g., C, ja; default: follow environment)")
    )
    parser.add_argument("--html-only", action="store_true", help=_("Output HTML quiz files only"))
    parser.add_argument("--aiken-only", action="store_true", help=_("Output Aiken format quiz files only"))
    parser.add_argument(
        "--chunk-size", type=int, default=15,
        help=_("Number of packets per chunk (default: 15)")
    )
    parser.add_argument(
        "--max-chunks", type=int, default=20,
        help=_("Maximum number of chunks for deep inspection (default: 20, 0 for unlimited)")
    )
    parser.add_argument(
        "--questions-per-file", type=int, default=10,
        help=_("Maximum number of questions per output file (default: 10, 0 for no splitting)")
    )
    parser.add_argument(
        "--stats-top-n", type=int, default=30,
        help=_("Top N entries to display per table for Endpoints/Conversations (default: 30)")
    )
    parser.add_argument(
        "--protocol-threshold", type=float, default=1.0,
        help=_("Minimum protocol ratio [%%] to extract detailed stats (default: 1.0)")
    )
    parser.add_argument(
        "--no-deep", action="store_true",
        help=_("Generate quizzes from statistical phases only without packet chunk inspection")
    )
    parser.add_argument(
        "--count-only", "--dry-run", action="store_true", dest="count_only",
        help=_("Only count extracted packets and total chunks without calling LLM")
    )
    parser.add_argument("--protocol-prompt", help=_("Path to protocol statistics prompt template"))
    parser.add_argument("--flow-prompt", help=_("Path to Endpoints/Conversations prompt template"))
    parser.add_argument("--chunk-prompt", help=_("Path to packet chunk prompt template"))

    args = parser.parse_args()
    set_locale(args.locale)

    pcap_path = Path(args.pcap)
    if not pcap_path.exists():
        print(_("[!] PCAP file not found: {path}").format(path=pcap_path))
        sys.exit(1)

    pcap_filename = pcap_path.name
    pcap_stem = pcap_path.stem

    if args.count_only:
        packets, all_chunks = count_packets_and_chunks(pcap_path, chunk_size=args.chunk_size)
        if not packets:
            print(_("[!] No analyzable packet data found."))
            sys.exit(1)

        total_packets = len(packets)
        total_chunks = len(all_chunks)
        processed_chunks = min(total_chunks, args.max_chunks) if args.max_chunks > 0 else total_chunks

        print(_("\n=== Packet & Chunk Count Summary ==="))
        print(_("Target file         : {filename}").format(filename=pcap_filename))
        print(_("Extracted packets   : {count}").format(count=total_packets))
        print(_("Chunk setting       : max {size} packet(s) per chunk").format(size=args.chunk_size))
        print(_("Total chunks        : {count}").format(count=total_chunks))
        if args.max_chunks > 0:
            print(
                _("Chunks to analyze   : {count} (--max-chunks {max_chunks})").format(
                    count=processed_chunks, max_chunks=args.max_chunks
                )
            )
            if total_chunks > args.max_chunks:
                print(
                    _(
                        "[!] Note: Total chunks ({total}) exceeds limit ({limit}). "
                        "Specify --max-chunks 0 or a larger value to analyze all chunks."
                    ).format(total=total_chunks, limit=args.max_chunks)
                )
        else:
            print(_("Chunks to analyze   : {count} (unlimited)").format(count=processed_chunks))
        return

    output_dir = Path(args.output) if args.output else Path(pcap_stem)
    output_dir.mkdir(parents=True, exist_ok=True)
    prompts_dir = output_dir / "prompts"
    prompts_dir.mkdir(parents=True, exist_ok=True)

    protocol_prompt_path = (
        Path(args.protocol_prompt)
        if args.protocol_prompt
        else resolve_template_path("protocol_stats_prompt.txt")
    )
    flow_prompt_path = (
        Path(args.flow_prompt)
        if args.flow_prompt
        else resolve_template_path("flow_stats_prompt.txt")
    )
    chunk_prompt_path = Path(args.chunk_prompt) if args.chunk_prompt else None

    # 1. Adaptive tshark 統計抽出 (2-Pass)
    stats_result = extract_tshark_statistics(
        pcap_path,
        protocol_threshold=args.protocol_threshold,
        stats_top_n=args.stats_top_n,
    )

    # 2a. プロトコル統計からの出題 + サマリー生成
    protocol_summary, protocol_questions, protocol_prompt_text = generate_stats_quiz_with_ollama(
        template_path=protocol_prompt_path,
        format_kwargs={
            "pcap_filename": pcap_filename,
            "protocol_stats_text": stats_result["protocol_stats_text"],
        },
        source_label="Protocol Statistics",
        stage_title=_("Phase 2a: Protocol Statistics"),
        model_name=args.model,
    )

    # 2b. Endpoints / Conversations 統計からの出題 + サマリー生成
    flow_summary, flow_questions, flow_prompt_text = generate_stats_quiz_with_ollama(
        template_path=flow_prompt_path,
        format_kwargs={
            "pcap_filename": pcap_filename,
            "protocol_summary": protocol_summary or _("(No summary)"),
            "flow_stats_text": stats_result["flow_stats_text"],
        },
        source_label="Endpoints / Conversations",
        stage_title=_("Phase 2b: Endpoints / Conversations"),
        model_name=args.model,
    )

    macro_summary = (
        f"{_('### Protocol Composition Summary')}\n"
        f"{protocol_summary or _('(No summary)')}\n\n"
        f"{_('### Communication Flow (Endpoints / Conversations) Summary')}\n"
        f"{flow_summary or _('(No summary)')}"
    )

    # 3. パケットチャンクごとのディープ解析 + 出題 + サマリー生成
    chunk_results: list[dict] = []
    if not args.no_deep:
        deep_result = run_deep_packet_pipeline(
            pcap_path,
            pcap_filename=pcap_filename,
            macro_summary=macro_summary,
            chunk_size=args.chunk_size,
            max_chunks=args.max_chunks,
            model_name=args.model,
            chunk_prompt_template_path=chunk_prompt_path,
        )
        chunk_results = deep_result["chunk_results"]

    # 4. 全クイズ候補の収集・重複排除・(指定時のみ) 上限選抜
    collected_questions: list[dict] = []
    collected_questions.extend(protocol_questions)
    collected_questions.extend(flow_questions)
    for cr in chunk_results:
        collected_questions.extend(cr["questions"])

    collected_questions = deduplicate_questions(collected_questions)

    if not collected_questions:
        print(_("[!] Failed to generate any valid quiz questions."))
        sys.exit(1)

    select_prompt_text = None
    if args.num_questions is not None and args.num_questions > 0 and len(collected_questions) > args.num_questions:
        final_questions, select_prompt_text = select_questions_with_ollama(
            collected_questions,
            num_questions=args.num_questions,
            pcap_filename=pcap_filename,
            model_name=args.model,
        )
    else:
        final_questions = collected_questions

    # ID を 1 から連番採番
    for idx, q in enumerate(final_questions, 1):
        q["id"] = idx

    base_title = _("SOC Training Quiz - {filename}").format(filename=pcap_filename)
    base_description = _(
        "Multiple-choice quiz evaluating traffic statistics, packet analysis, "
        "and protocol understanding based on observed facts in {filename}."
    ).format(filename=pcap_filename)

    quiz_data = {
        "title": base_title,
        "description": base_description,
        "questions": final_questions,
    }

    # 出力制御フラグの設定
    generate_html = True
    generate_aiken = True
    if args.html_only and not args.aiken_only:
        generate_aiken = False
    elif args.aiken_only and not args.html_only:
        generate_html = False

    # トレーサビリティ用ファイルの保存
    # 1) summary.txt
    summary_parts = [
        "============================================================",
        _("1. tshark Protocol Hierarchy & Application Protocol Statistics"),
        "============================================================",
        stats_result["protocol_stats_text"],
        "",
        "============================================================",
        _("2. tshark Endpoints / Conversations Statistics"),
        "============================================================",
        stats_result["flow_stats_text"],
        "",
        "============================================================",
        _("3. LLM-Generated Summaries (Macro Statistics & Packet Chunks)"),
        "============================================================",
        macro_summary,
    ]
    for cr in chunk_results:
        summary_parts.append(
            _("\n### Chunk {chunk_index} ({packet_range})\n{summary}").format(
                chunk_index=cr["chunk_index"],
                packet_range=cr["packet_range"],
                summary=cr["summary"] or _("(No summary)"),
            )
        )

    with open(output_dir / "summary.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(summary_parts) + "\n")

    # 2) prompts/
    with open(prompts_dir / "01_protocol_stats.txt", "w", encoding="utf-8") as f:
        f.write(protocol_prompt_text)
    with open(prompts_dir / "02_flow_stats.txt", "w", encoding="utf-8") as f:
        f.write(flow_prompt_text)
    for cr in chunk_results:
        with open(prompts_dir / f"03_chunk_{cr['chunk_index']:03d}.txt", "w", encoding="utf-8") as f:
            f.write(cr["prompt"])
    if select_prompt_text is not None:
        with open(prompts_dir / "04_select.txt", "w", encoding="utf-8") as f:
            f.write(select_prompt_text)

    # 3) response.json
    with open(output_dir / "response.json", "w", encoding="utf-8") as f:
        json.dump(quiz_data, f, ensure_ascii=False, indent=2)

    # 4) 分割エクスポート (HTML / Aiken)
    parts = split_questions(final_questions, args.questions_per_file)
    is_multi_part = len(parts) > 1

    if generate_html:
        copy_assets(output_dir)

    if not is_multi_part:
        if generate_html:
            html_content = render_html(quiz_data)
            with open(output_dir / f"{pcap_stem}.html", "w", encoding="utf-8") as f:
                f.write(html_content)
        if generate_aiken:
            aiken_content = render_aiken(quiz_data)
            with open(output_dir / f"{pcap_stem}_aiken.txt", "w", encoding="utf-8") as f:
                f.write(aiken_content)
    else:
        parts_meta = []
        q_cursor = 1
        back_label = html_lib.escape(_("← Back to Parts Index"))
        index_link = (
            '<a href="index.html" class="text-xs px-3 py-1.5 rounded-lg bg-slate-800 '
            f'hover:bg-slate-700 text-sky-400 border border-slate-700 transition">{back_label}</a>'
        )
        for part_idx, part_questions in enumerate(parts, 1):
            start_q = q_cursor
            end_q = q_cursor + len(part_questions) - 1
            q_cursor = end_q + 1

            part_quiz_data = {
                "title": f"{base_title} (Part {part_idx:02d}/{len(parts):02d})",
                "description": _("{description} (Questions {start} - {end})").format(
                    description=base_description, start=start_q, end=end_q
                ),
                "questions": part_questions,
            }
            part_html_name = f"{pcap_stem}_part{part_idx:02d}.html"
            part_aiken_name = f"{pcap_stem}_part{part_idx:02d}_aiken.txt"

            if generate_html:
                with open(output_dir / part_html_name, "w", encoding="utf-8") as f:
                    f.write(render_html(part_quiz_data, index_link_html=index_link))
            if generate_aiken:
                with open(output_dir / part_aiken_name, "w", encoding="utf-8") as f:
                    f.write(render_aiken(part_quiz_data))

            parts_meta.append({
                "part_num": f"{part_idx:02d}",
                "filename": part_html_name,
                "question_count": len(part_questions),
                "question_range": _("Questions {start} - {end}").format(start=start_q, end=end_q),
                "sources": list(dict.fromkeys(q.get("source", "") for q in part_questions if q.get("source"))),
            })

        if generate_html:
            index_html = render_index_html(
                title=base_title,
                description=base_description,
                total_questions=len(final_questions),
                parts_meta=parts_meta,
            )
            with open(output_dir / "index.html", "w", encoding="utf-8") as f:
                f.write(index_html)

    completion_msg = _("[+] Quiz generation complete: {total} question(s)").format(
        total=len(final_questions)
    )
    if is_multi_part:
        completion_msg += _(" (split into {parts} parts)").format(parts=len(parts))
    completion_msg += f" -> {output_dir.resolve()}"
    print(completion_msg)


if __name__ == "__main__":
    main()
