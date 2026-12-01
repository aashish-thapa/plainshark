"""Tool adapters. Register a new tool here; nothing else changes."""
from __future__ import annotations

from typing import Callable, Dict

from .base import Adapter
from .wireshark import WiresharkDisplayFilterAdapter

# Lazy factories: building an adapter may require an external tool (tshark), so we
# only construct the one a run actually needs.
ADAPTER_FACTORIES: Dict[str, Callable[[], Adapter]] = {
    WiresharkDisplayFilterAdapter.name: WiresharkDisplayFilterAdapter,
}


def build_adapter(tool: str) -> Adapter:
    try:
        factory = ADAPTER_FACTORIES[tool]
    except KeyError:
        raise KeyError(
            f"no adapter for tool '{tool}'; known tools: {sorted(ADAPTER_FACTORIES)}"
        )
    return factory()


__all__ = ["Adapter", "WiresharkDisplayFilterAdapter", "build_adapter", "ADAPTER_FACTORIES"]
