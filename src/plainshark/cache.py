"""A tiny on-disk cache for translated filters.

`ask` is deterministic (temperature 0) for a given (query, model, endpoint), so a
repeated question needs no model round-trip. The cache is a single JSON file. A
cache miss is always safe, so an unreadable or corrupt cache is treated as empty
and a cache we cannot persist is a performance loss, never an error.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Dict, Optional


def _key(query: str, model: str, base_url: str) -> str:
    raw = "\x00".join((query, model, base_url)).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _read(path: Path) -> Dict[str, str]:
    try:
        store = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return store if isinstance(store, dict) else {}


def load(path: Path, query: str, model: str, base_url: str) -> Optional[str]:
    """The cached filter for this request, or None on a miss."""
    value = _read(path).get(_key(query, model, base_url))
    return value if isinstance(value, str) else None


def store(path: Path, query: str, model: str, base_url: str, filter_str: str) -> None:
    """Record `filter_str` for this request; best-effort, never raises."""
    entries = _read(path)
    entries[_key(query, model, base_url)] = filter_str
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(entries), encoding="utf-8")
    except OSError:
        pass  # persisting the cache failed; the next call simply re-asks the model
