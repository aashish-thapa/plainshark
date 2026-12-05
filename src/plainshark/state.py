"""Remember the last filter so a refinement can build on it.

`ask`/`grep`/`watch` are separate processes, so "the filter I just made" has to
live on disk between runs. This is a single file holding one line. Losing it only
means the next refinement has nothing to build on, so every read and write is
best-effort and never raises.
"""
from __future__ import annotations

from pathlib import Path
from typing import Optional


def read_last(path: Path) -> Optional[str]:
    """The last stored filter, or None if there is none / it can't be read."""
    try:
        text = path.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return text or None


def write_last(path: Path, filter_str: str) -> None:
    """Record `filter_str` as the last filter; best-effort, never raises."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(filter_str, encoding="utf-8")
    except OSError:
        pass  # a filter we cannot persist just means no refinement next time
