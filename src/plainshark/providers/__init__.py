"""Candidate providers. Register new ones here."""
from __future__ import annotations

from typing import Callable, Dict

from .base import Provider
from .naive import NaiveProvider

PROVIDER_FACTORIES: Dict[str, Callable[[], Provider]] = {
    NaiveProvider.name: NaiveProvider,
}


def build_provider(name: str) -> Provider:
    try:
        factory = PROVIDER_FACTORIES[name]
    except KeyError:
        raise KeyError(
            f"unknown provider '{name}'; known providers: {sorted(PROVIDER_FACTORIES)}"
        )
    return factory()


__all__ = ["Provider", "NaiveProvider", "build_provider", "PROVIDER_FACTORIES"]
