"""Render the packets a filter matches as a compact, aligned table.

Separate from the scorer's adapter: scoring needs frame-number sets, `grep` needs
human-readable rows. Different jobs, different code.
"""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from typing import List, Optional

COLUMNS = [
    "frame.number",
    "frame.time_relative",
    "_ws.col.Source",
    "_ws.col.Destination",
    "_ws.col.Protocol",
    "_ws.col.Info",
]


class TsharkNotFound(RuntimeError):
    pass


@dataclass(frozen=True)
class Packet:
    number: str
    time: str
    src: str
    dst: str
    proto: str
    info: str


def matching_packets(
    pcap: str, filter_str: str, tshark_path: Optional[str] = None, timeout: float = 30.0
) -> Optional[List[Packet]]:
    """Packets `filter_str` selects in `pcap`, or None if the filter is invalid."""
    tshark = tshark_path or shutil.which("tshark")
    if tshark is None:
        raise TsharkNotFound("tshark not found on PATH; install the Wireshark CLI")
    if not filter_str.strip():
        return None

    args = [tshark, "-r", pcap, "-Y", filter_str, "-T", "fields", "-E", "separator=/t"]
    for column in COLUMNS:
        args += ["-e", column]
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None
    if result.returncode != 0:
        return None

    packets = []
    for line in result.stdout.splitlines():
        parts = line.split("\t")
        parts += [""] * (len(COLUMNS) - len(parts))
        packets.append(Packet(*[p.strip() for p in parts[: len(COLUMNS)]]))
    return packets


def validate_filter(filter_str: str) -> Optional[str]:
    """Return None if `filter_str` is a valid Wireshark display filter, else a
    short error message. Uses `dftest` (ships with Wireshark); if it is not on
    PATH, validation is skipped (returns None) so we never block on its absence.
    """
    dftest = shutil.which("dftest")
    if dftest is None or not filter_str.strip():
        return None
    try:
        result = subprocess.run([dftest, filter_str], capture_output=True, text=True, timeout=10)
    except (subprocess.TimeoutExpired, OSError):
        return None
    if result.returncode == 0:
        return None
    message = (result.stderr or result.stdout).strip().splitlines()
    return message[-1].strip() if message else "not a valid display filter"


def _truncate(text: str, width: int) -> str:
    return text if len(text) <= width else text[: width - 1] + "…"


def format_packets(packets: List[Packet], max_addr: int = 24, max_info: int = 60) -> str:
    headers = ("#", "Time", "Source", "Destination", "Proto", "Info")
    rows = []
    for p in packets:
        try:
            time = f"{float(p.time):.3f}"
        except ValueError:
            time = p.time
        rows.append((
            p.number, time,
            _truncate(p.src, max_addr), _truncate(p.dst, max_addr),
            p.proto, _truncate(p.info, max_info),
        ))

    table = [headers] + rows
    widths = [max(len(row[i]) for row in table) for i in range(len(headers))]

    def render(row):
        return "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row))

    lines = [render(headers), render(tuple("-" * w for w in widths))]
    lines += [render(r) for r in rows]
    return "\n".join(lines)


# --- live streaming: widths are fixed since rows arrive one at a time ---

_STREAM = [("#", 5), ("Time", 8), ("Source", 24), ("Destination", 24), ("Proto", 7)]


def stream_header() -> str:
    return "  ".join(name.ljust(width) for name, width in _STREAM) + "  Info"


def stream_row(packet: Packet, max_info: int = 72) -> str:
    try:
        time = f"{float(packet.time):.3f}"
    except ValueError:
        time = packet.time
    fields = [packet.number, time, packet.src, packet.dst, packet.proto]
    cells = [_truncate(value, width).ljust(width) for value, (_, width) in zip(fields, _STREAM)]
    return "  ".join(cells) + "  " + _truncate(packet.info, max_info)
