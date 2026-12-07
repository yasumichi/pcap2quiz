import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

from pcap2quiz.i18n import _


# トランスポート/下位レイヤーとして常に構造扱いし、「目立つアプリプロトコル」判定から除外するプロトコル名
BASE_LAYERS = {
    "frame",
    "eth",
    "ethertype",
    "sll",
    "ip",
    "ipv6",
    "tcp",
    "udp",
    "sctp",
    "wlan",
    "radiotap",
    "ppi",
    "llc",
    "data",
    "raw",
}

# Endpoints / Conversations の標準対象レイヤー
FLOW_LAYER_TYPES = ["ip", "ipv6", "tcp", "udp", "eth", "wlan", "sctp"]

# アプリケーションプロトコルと tshark -z 統計オプションのマッピング
PROTOCOL_STAT_MAP = {
    "dns": ["dns_qr,tree"],
    "http": ["http,tree", "http_req,tree"],
    "http2": ["http2,tree"],
    "dhcp": ["dhcp,stat"],
    "bootp": ["dhcp,stat"],
    "smb": ["smb,srt", "smb,sids"],
    "smb2": ["smb2,srt"],
    "icmp": ["icmp,srt"],
    "icmpv6": ["icmpv6,srt"],
}

# 平文認証情報抽出 (-z credentials) の対象となり得るプロトコル
CREDENTIAL_PROTOCOLS = {"ftp", "smtp", "pop", "imap", "http"}

# tree/stat 系出力が極端に長大な場合の1ブロック最大行数
MAX_TREE_LINES = 80


def run_tshark(args: list[str]) -> str:
    """
    tshark コマンドを実行し、標準出力テキストを返す
    """
    cmd = ["tshark", *args]
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        return result.stdout
    except FileNotFoundError:
        print(_("[!] tshark command not found. Please ensure Wireshark/tshark is installed."))
        sys.exit(1)
    except subprocess.CalledProcessError as e:
        print(_("[!] Failed to execute tshark ({cmd}): {stderr}").format(cmd=" ".join(cmd), stderr=e.stderr))
        sys.exit(1)


def extract_protocol_hierarchy(pcap_path: str | Path) -> tuple[str, dict]:
    """
    Pass 1: tshark -z io,phs を実行し、プロトコル階層統計のテキストと構造化データを返す
    """
    raw_output = run_tshark(["-r", str(pcap_path), "-n", "-q", "-z", "io,phs"])

    protocols = []
    total_frames = 0
    total_bytes = 0
    parent_stack: list[tuple[int, str]] = []

    line_pattern = re.compile(r"^(\s*)([A-Za-z0-9_.-]+)\s+frames:(\d+)\s+bytes:(\d+)")
    for line in raw_output.splitlines():
        m = line_pattern.match(line)
        if not m:
            continue
        indent = len(m.group(1))
        name = m.group(2).lower()
        frames = int(m.group(3))
        nbytes = int(m.group(4))

        while parent_stack and parent_stack[-1][0] >= indent:
            parent_stack.pop()
        parent_name = parent_stack[-1][1] if parent_stack else None
        ancestors = [p[1] for p in parent_stack]
        parent_stack.append((indent, name))

        if name == "frame" and total_frames == 0:
            total_frames = frames
            total_bytes = nbytes

        protocols.append({
            "name": name,
            "frames": frames,
            "bytes": nbytes,
            "indent": indent,
            "parent": parent_name,
            "ancestors": ancestors,
        })

    if total_frames == 0 and protocols:
        total_frames = max(p["frames"] for p in protocols)
        total_bytes = max(p["bytes"] for p in protocols)

    for p in protocols:
        p["ratio_pct"] = (p["frames"] / total_frames * 100.0) if total_frames > 0 else 0.0

    # 整形済み io,phs ブロックを抽出
    phs_lines = [
        line for line in raw_output.splitlines()
        if line.strip() and not set(line.strip()) == {"="}
    ]
    phs_text = "\n".join(phs_lines).strip()

    parsed = {
        "total_frames": total_frames,
        "total_bytes": total_bytes,
        "protocols": protocols,
    }
    return phs_text, parsed


def _detect_prominent_protocols(parsed_phs: dict, protocol_threshold: float) -> tuple[list[dict], list[str]]:
    """
    io,phs の解析結果から、目立つ上位プロトコルおよび存在するベースレイヤーを特定する
    """
    total_frames = parsed_phs["total_frames"]
    aggregated: dict[str, dict] = {}
    present_layers_set = set()

    for p in parsed_phs["protocols"]:
        name = p["name"]
        if name in FLOW_LAYER_TYPES:
            present_layers_set.add(name)
        if name in BASE_LAYERS:
            continue

        if name not in aggregated:
            aggregated[name] = {
                "name": name,
                "frames": 0,
                "bytes": 0,
                "ancestors": set(),
            }
        aggregated[name]["frames"] += p["frames"]
        aggregated[name]["bytes"] += p["bytes"]
        aggregated[name]["ancestors"].update(p["ancestors"])

    prominent = []
    for info in aggregated.values():
        ratio = (info["frames"] / total_frames * 100.0) if total_frames > 0 else 0.0
        info["ratio_pct"] = ratio
        if ratio >= protocol_threshold:
            prominent.append(info)

    prominent.sort(key=lambda x: (x["frames"], x["bytes"]), reverse=True)
    present_layers = [layer for layer in FLOW_LAYER_TYPES if layer in present_layers_set]
    return prominent, present_layers


def _extract_top_field_values(pcap_path: str | Path, display_filter: str, field: str, top_n: int = 15) -> list[tuple[str, int]]:
    """
    tshark -T fields を用いて特定フィールドの上位出現値を軽量に集計する
    """
    output = run_tshark([
        "-r", str(pcap_path), "-n",
        "-Y", display_filter,
        "-T", "fields",
        "-e", field,
    ])
    counter: Counter[str] = Counter()
    for line in output.splitlines():
        val = line.strip()
        if not val:
            continue
        for item in val.split(","):
            item = item.strip()
            if item:
                counter[item] += 1
    return counter.most_common(top_n)


def _trim_tree_blocks(raw_output: str, max_lines_per_block: int = MAX_TREE_LINES) -> str:
    """
    tshark の tree/stat 出力をブロック単位に整形し、極端に長いブロックを省略する
    """
    blocks = re.split(r"(?m)^={10,}\s*$", raw_output)
    cleaned_blocks = []

    for block in blocks:
        lines = [ln for ln in block.splitlines() if ln.strip()]
        if not lines:
            continue
        # 末尾の区切り線 (---...) を除いた実データ行数をチェック
        non_sep = [ln for ln in lines if not set(ln.strip()) == {"-"}]
        if len(non_sep) <= 2:
            continue

        if len(lines) > max_lines_per_block:
            kept = lines[:max_lines_per_block]
            kept.append(
                _("... (showing top {max_lines} of {total_lines} lines)").format(
                    max_lines=max_lines_per_block, total_lines=len(lines)
                )
            )
        else:
            kept = lines

        # 過剰な連続スペースを圧縮して LLM トークン消費を抑制
        compact = [re.sub(r" {3,}", "  ", ln.rstrip()) for ln in kept]
        cleaned_blocks.append("\n".join(compact))

    return "\n\n".join(cleaned_blocks)


def _extract_app_protocol_stats(
    pcap_path: str | Path,
    prominent_protocols: list[dict],
    top_n: int = 15,
) -> str:
    """
    Pass 2a: 目立つアプリケーションプロトコルに対する -z 統計および補助フィールドサマリを抽出
    """
    z_opts: list[str] = []
    seen_z: set[str] = set()
    include_credentials = False

    for proto in prominent_protocols:
        name = proto["name"]
        if name in CREDENTIAL_PROTOCOLS:
            include_credentials = True
        for z in PROTOCOL_STAT_MAP.get(name, []):
            if z not in seen_z:
                seen_z.add(z)
                z_opts.extend(["-z", z])

    if include_credentials and "credentials" not in seen_z:
        z_opts.extend(["-z", "credentials"])

    sections: list[str] = []

    if z_opts:
        raw_tree = run_tshark(["-r", str(pcap_path), "-n", "-q", *z_opts])
        trimmed = _trim_tree_blocks(raw_tree)
        if trimmed:
            sections.append(trimmed)

    # 専用 tree 統計で具体的な名前が取れない主要プロトコル向けの軽量フィールド集計
    prominent_names = {p["name"] for p in prominent_protocols}

    if "dns" in prominent_names:
        top_dns = _extract_top_field_values(pcap_path, "dns.qry.name", "dns.qry.name", top_n=top_n)
        if top_dns:
            lines = ["[DNS Top Queried Domain Names]"]
            for domain, cnt in top_dns:
                lines.append(f"- {domain}: {cnt} packets")
            sections.append("\n".join(lines))

    if prominent_names & {"tls", "ssl"}:
        top_sni = _extract_top_field_values(
            pcap_path,
            "tls.handshake.extensions_server_name",
            "tls.handshake.extensions_server_name",
            top_n=top_n,
        )
        if top_sni:
            lines = ["[TLS Top SNI (Server Name Indication)]"]
            for sni, cnt in top_sni:
                lines.append(f"- {sni}: {cnt} packets")
            sections.append("\n".join(lines))

    return "\n\n".join(sections)


def _parse_frame_count_from_row(row: str, is_conv: bool) -> int:
    """
    Endpoints / Conversations テーブルのデータ行から総フレーム数を取得してソートキーとする
    """
    matches = re.findall(r"(\d+)\s+[\d.]+\s+(?:bytes|[kMG]?B)", row, re.IGNORECASE)
    if not matches:
        return 0
    if is_conv:
        # Conversations は <- , -> , Total の3組があるため3番目（または末尾）を使用
        return int(matches[2]) if len(matches) >= 3 else int(matches[-1])
    # Endpoints は先頭の組が合計 Packets / Bytes
    return int(matches[0])


def _format_endpoints_conv_tables(raw_output: str, top_n: int = 30) -> str:
    """
    tshark の endpoints / conv 出力から空テーブルを除外し、
    通信量（Frames/Packets）降順ソート＋上位 top_n 件にトリミングする
    """
    blocks = re.split(r"(?m)^={10,}\s*$", raw_output)
    formatted_tables: list[str] = []

    for block in blocks:
        lines = [ln.rstrip() for ln in block.splitlines() if ln.strip()]
        if not lines:
            continue

        title = lines[0].strip()
        is_conv = "Conversations" in title

        header_lines = []
        data_lines = []
        in_data = False

        for ln in lines:
            if not in_data:
                header_lines.append(ln)
                # 列ヘッダ最終行（| Frames  Bytes | や | Packets | ... を含む行）の次からデータ行
                if "|" in ln and ("Bytes" in ln or "Packets" in ln):
                    in_data = True
            else:
                data_lines.append(ln)

        if not data_lines:
            # データが0件のテーブル（例: IPv6 が存在しない場合の IPv6 Endpoints）は除外
            continue

        data_lines.sort(key=lambda r: _parse_frame_count_from_row(r, is_conv=is_conv), reverse=True)
        total_rows = len(data_lines)
        if top_n > 0 and total_rows > top_n:
            shown_rows = data_lines[:top_n]
            shown_rows.append(
                _("... (showing top {top_n} of {total_rows} entries by traffic volume)").format(
                    top_n=top_n, total_rows=total_rows
                )
            )
        else:
            shown_rows = data_lines

        table_text = "\n".join([*header_lines, *shown_rows])
        formatted_tables.append(table_text)

    return "\n\n".join(formatted_tables)


def _extract_flow_stats(
    pcap_path: str | Path,
    present_layers: list[str],
    prominent_protocols: list[dict],
    top_n: int = 30,
) -> str:
    """
    Pass 2b: Endpoints および Conversations（目立つアプリプロトコル向けフィルタ付き含む）を抽出
    """
    z_opts: list[str] = []
    seen_z: set[str] = set()

    for layer in present_layers:
        for prefix in ("endpoints", "conv"):
            opt = f"{prefix},{layer}"
            if opt not in seen_z:
                seen_z.add(opt)
                z_opts.extend(["-z", opt])

    # 目立つアプリケーションプロトコル（上位5件まで）に対するフィルタ付き Conversations を追加
    added_app_conv = 0
    for proto in prominent_protocols:
        if added_app_conv >= 5:
            break
        name = proto["name"]
        ancestors = proto["ancestors"]
        target_l4 = None
        if "tcp" in ancestors:
            target_l4 = "tcp"
        elif "udp" in ancestors:
            target_l4 = "udp"
        elif "ip" in ancestors:
            target_l4 = "ip"
        elif "ipv6" in ancestors:
            target_l4 = "ipv6"
        elif "eth" in ancestors:
            target_l4 = "eth"

        if target_l4:
            opt = f"conv,{target_l4},{name}"
            if opt not in seen_z:
                seen_z.add(opt)
                z_opts.extend(["-z", opt])
                added_app_conv += 1

    if not z_opts:
        return ""

    raw_output = run_tshark(["-r", str(pcap_path), "-n", "-q", *z_opts])
    return _format_endpoints_conv_tables(raw_output, top_n=top_n)


def extract_tshark_statistics(
    pcap_path: str | Path,
    protocol_threshold: float = 1.0,
    stats_top_n: int = 30,
) -> dict:
    """
    2パス方式で PCAP 全体の tshark 統計を抽出し、
    プロトコル統計テキストと Endpoints/Conversations 統計テキストを返す
    """
    print(_("[*] [Pass 1] Extracting tshark protocol hierarchy statistics (io,phs): {path}").format(path=pcap_path))
    phs_text, parsed_phs = extract_protocol_hierarchy(pcap_path)

    if parsed_phs["total_frames"] == 0:
        print(_("[!] No analyzable packet data found."))
        sys.exit(1)

    prominent_protocols, present_layers = _detect_prominent_protocols(
        parsed_phs, protocol_threshold=protocol_threshold
    )

    prominent_summary_lines = [
        _("Total frames: {frames} / Total bytes: {bytes} bytes").format(
            frames=parsed_phs["total_frames"], bytes=parsed_phs["total_bytes"]
        ),
        _("Detected base layers: {layers}").format(
            layers=", ".join(present_layers) if present_layers else _("none")
        ),
    ]
    if prominent_protocols:
        items = [
            f"{p['name']} ({p['frames']} frames, {p['ratio_pct']:.1f}%)"
            for p in prominent_protocols
        ]
        prominent_summary_lines.append(
            _("Prominent protocols (ratio >= {threshold:.1f}%): {items}").format(
                threshold=protocol_threshold, items=", ".join(items)
            )
        )
    else:
        prominent_summary_lines.append(
            _("Prominent application protocols (ratio >= {threshold:.1f}%): none").format(
                threshold=protocol_threshold
            )
        )

    print(
        _("[*] [Pass 2] Extracting dynamic statistics (layers: {layers} / prominent protocols: {count})").format(
            layers=", ".join(present_layers), count=len(prominent_protocols)
        )
    )

    app_stats_text = _extract_app_protocol_stats(
        pcap_path, prominent_protocols, top_n=min(stats_top_n, 20)
    )
    flow_stats_text = _extract_flow_stats(
        pcap_path, present_layers, prominent_protocols, top_n=stats_top_n
    )

    protocol_sections = [
        _("=== Analysis Overview ==="),
        "\n".join(prominent_summary_lines),
        "=== Protocol Hierarchy Statistics (io,phs) ===",
        phs_text,
    ]
    if app_stats_text:
        protocol_sections.extend([
            "=== Prominent Application Protocol Statistics ===",
            app_stats_text,
        ])

    return {
        "total_frames": parsed_phs["total_frames"],
        "total_bytes": parsed_phs["total_bytes"],
        "present_layers": present_layers,
        "prominent_protocols": prominent_protocols,
        "protocol_stats_text": "\n\n".join(protocol_sections),
        "flow_stats_text": flow_stats_text if flow_stats_text else _("No matching Endpoints / Conversations statistics found."),
    }
