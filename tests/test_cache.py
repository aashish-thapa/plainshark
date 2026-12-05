from __future__ import annotations

from plainshark import cache


def test_round_trip(tmp_path):
    path = tmp_path / "c.json"
    assert cache.load(path, "q", "m", "u") is None
    cache.store(path, "q", "m", "u", "tcp")
    assert cache.load(path, "q", "m", "u") == "tcp"


def test_key_is_sensitive_to_model_and_endpoint(tmp_path):
    path = tmp_path / "c.json"
    cache.store(path, "q", "m1", "u1", "a")
    assert cache.load(path, "q", "m2", "u1") is None  # different model
    assert cache.load(path, "q", "m1", "u2") is None  # different endpoint
    assert cache.load(path, "q", "m1", "u1") == "a"


def test_corrupt_cache_is_a_miss_and_recovers(tmp_path):
    path = tmp_path / "c.json"
    path.write_text("not json{", encoding="utf-8")
    assert cache.load(path, "q", "m", "u") is None
    cache.store(path, "q", "m", "u", "tcp")  # overwrites the garbage
    assert cache.load(path, "q", "m", "u") == "tcp"


def test_store_is_best_effort(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    target = blocker / "sub" / "c.json"  # parent is a file: mkdir will fail
    cache.store(target, "q", "m", "u", "tcp")  # must not raise
    assert cache.load(target, "q", "m", "u") is None
