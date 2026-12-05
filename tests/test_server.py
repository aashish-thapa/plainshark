from __future__ import annotations

import subprocess
import time

from plainshark import server

LOCAL = "http://localhost:8081/v1"


def test_is_local_distinguishes_local_from_remote():
    assert server.is_local(LOCAL)
    assert server.is_local("http://127.0.0.1:9000/v1")
    assert not server.is_local("http://nixos:8081/v1")
    assert not server.is_local("https://api.openai.com/v1")


def test_is_up_false_for_a_closed_port():
    assert server.is_up("http://127.0.0.1:1/v1", timeout=1.0) is False


def test_ensure_noop_when_already_up(tmp_path):
    spawned = []
    reason = server.ensure_running(
        LOCAL, "ignored", cache_dir=tmp_path,
        probe=lambda url: True, spawn=lambda *a: spawned.append(a),
    )
    assert reason is None and spawned == []


def test_ensure_spawns_then_waits_until_ready(tmp_path):
    model = tmp_path / "m.gguf"
    model.write_bytes(b"x")
    seen = {"n": 0}

    def probe(url):
        seen["n"] += 1
        return seen["n"] > 1  # down on the first probe, up after we spawn

    spawned = []
    reason = server.ensure_running(
        LOCAL, str(model), cache_dir=tmp_path,
        probe=probe, spawn=lambda *a: spawned.append(a),
    )
    assert reason is None and len(spawned) == 1


def test_ensure_reports_missing_model(tmp_path):
    def must_not_spawn(*a):
        raise AssertionError("must not spawn when the model is missing")

    reason = server.ensure_running(
        LOCAL, str(tmp_path / "nope.gguf"), cache_dir=tmp_path,
        probe=lambda url: False, spawn=must_not_spawn,
    )
    assert reason is not None and "model not found" in reason


def test_ensure_reports_missing_binary(tmp_path, monkeypatch):
    monkeypatch.setattr(server.shutil, "which", lambda name: None)
    reason = server.ensure_running(
        LOCAL, "ignored", cache_dir=tmp_path, probe=lambda url: False,
    )
    assert reason is not None and "not found on PATH" in reason


def test_ensure_times_out_when_never_ready(tmp_path):
    model = tmp_path / "m.gguf"
    model.write_bytes(b"x")
    reason = server.ensure_running(
        LOCAL, str(model), cache_dir=tmp_path, wait=0.3,
        probe=lambda url: False, spawn=lambda *a: None,
    )
    assert reason is not None and "did not become ready" in reason


def test_stop_without_pidfile(tmp_path):
    assert "no tracked server" in server.stop(tmp_path)


def test_stop_clears_stale_pidfile(tmp_path):
    server.pidfile(tmp_path).write_text("999999", encoding="utf-8")  # almost certainly dead
    assert "stale" in server.stop(tmp_path)
    assert not server.pidfile(tmp_path).exists()


def test_stop_kills_a_live_process(tmp_path):
    proc = subprocess.Popen(["sleep", "30"])
    server.pidfile(tmp_path).write_text(str(proc.pid), encoding="utf-8")
    message = server.stop(tmp_path)
    assert "stopped server" in message
    for _ in range(40):
        if proc.poll() is not None:
            break
        time.sleep(0.05)
    assert proc.poll() is not None  # it was terminated
