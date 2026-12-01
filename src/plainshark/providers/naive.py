"""A deliberately dumb keyword baseline.

Its job is to FAIL most tasks. If the naive provider scores high, the benchmark
is trivially gameable and the task set needs harder cases. It maps a few protocol
keywords in the prompt to the matching single-field display filter and abstains
on anything else.
"""
from __future__ import annotations

# Ordered: first keyword found in the prompt wins.
_KEYWORD_FILTERS = (
    ("dns", "dns"),
    ("tls", "tls"),
    ("ssl", "tls"),
    ("http", "http"),
    ("tcp", "tcp"),
    ("udp", "udp"),
    ("icmp", "icmp"),
    ("arp", "arp"),
)


class NaiveProvider:
    name = "naive"

    def generate(self, prompt: str, tool: str) -> str:
        lowered = prompt.lower()
        for keyword, filter_str in _KEYWORD_FILTERS:
            if keyword in lowered:
                return filter_str
        return ""
