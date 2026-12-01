"""The one seam for a candidate source.

A provider maps a natural-language prompt to a filter string for a given tool.
Your fine-tuned local model, a cloud API, the untuned base model, and the naive
baseline are all providers behind this interface, so the runner grades them
apples-to-apples.
"""
from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class Provider(Protocol):
    name: str

    def generate(self, prompt: str, tool: str) -> str:
        """Return a candidate filter string for `prompt` targeting `tool`.

        Return "" to abstain; the scorer treats an empty/invalid filter as a fail.
        """
        ...
