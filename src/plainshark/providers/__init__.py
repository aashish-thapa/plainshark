"""Candidate providers. Register new ones in PROVIDER_BUILDERS.

A builder takes a shared ProviderConfig and returns a Provider. Providers that
need no configuration (like `naive`) simply ignore it, so adding a configurable
provider never edits a construction switch.
"""
from __future__ import annotations

from typing import Callable, Dict, Optional

from .base import Provider
from .naive import NaiveProvider
from .openai_compat import OpenAICompatibleProvider, ProviderConfig

PROVIDER_BUILDERS: Dict[str, Callable[[ProviderConfig], Provider]] = {
    "naive": lambda config: NaiveProvider(),
    "openai": lambda config: OpenAICompatibleProvider(config),
}


def build_provider(name: str, config: Optional[ProviderConfig] = None) -> Provider:
    try:
        builder = PROVIDER_BUILDERS[name]
    except KeyError:
        raise KeyError(
            f"unknown provider '{name}'; known providers: {sorted(PROVIDER_BUILDERS)}"
        )
    return builder(config or ProviderConfig())


__all__ = [
    "Provider",
    "NaiveProvider",
    "OpenAICompatibleProvider",
    "ProviderConfig",
    "build_provider",
    "PROVIDER_BUILDERS",
]
