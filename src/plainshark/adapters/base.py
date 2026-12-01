"""The one seam for a target tool.

An adapter knows how to run a filter for ONE tool (Wireshark display filter,
tcpdump/BPF, ...) against a fixture and report the frames it selects. Adding a
new tool is a new adapter, never an edit to the scorer or runner.
"""
from __future__ import annotations

from typing import Optional, Protocol, runtime_checkable

from ..scoring import FrameSet


@runtime_checkable
class Adapter(Protocol):
    name: str

    def select(self, filter_str: str, fixture_path: str) -> Optional[FrameSet]:
        """Return the frame numbers `filter_str` selects on `fixture_path`.

        Return `None` if the filter is invalid or cannot be executed; the scorer
        treats that as a failed (invalid) candidate. An empty frozenset means the
        filter ran and matched nothing.
        """
        ...
