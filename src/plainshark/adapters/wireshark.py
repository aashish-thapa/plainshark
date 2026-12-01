"""Wireshark display-filter adapter: grade a filter by running tshark.

`tshark -r <pcap> -Y <filter> -T fields -e frame.number` prints the frame number
of every packet the display filter selects. That set is the ground truth.
"""
from __future__ import annotations

import shutil
import subprocess
from typing import Optional

from ..scoring import FrameSet


class TsharkNotFound(RuntimeError):
    pass


class WiresharkDisplayFilterAdapter:
    name = "wireshark-display-filter"

    def __init__(self, tshark_path: Optional[str] = None, timeout: float = 30.0):
        resolved = tshark_path or shutil.which("tshark")
        if resolved is None:
            raise TsharkNotFound(
                "tshark not found on PATH; install Wireshark CLI to run grading"
            )
        self._tshark = resolved
        self._timeout = timeout

    def select(self, filter_str: str, fixture_path: str) -> Optional[FrameSet]:
        if not filter_str.strip():
            return None
        try:
            result = subprocess.run(
                [
                    self._tshark,
                    "-r",
                    fixture_path,
                    "-Y",
                    filter_str,
                    "-T",
                    "fields",
                    "-e",
                    "frame.number",
                ],
                capture_output=True,
                text=True,
                timeout=self._timeout,
            )
        except subprocess.TimeoutExpired:
            return None

        # tshark exits non-zero when the display filter is syntactically invalid.
        if result.returncode != 0:
            return None

        frames = set()
        for line in result.stdout.splitlines():
            line = line.strip()
            if line:
                try:
                    frames.add(int(line))
                except ValueError:
                    return None
        return frozenset(frames)
