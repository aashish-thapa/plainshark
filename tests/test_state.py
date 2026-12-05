from __future__ import annotations

from plainshark import state


def test_round_trip(tmp_path):
    path = tmp_path / "last.txt"
    assert state.read_last(path) is None
    state.write_last(path, "dns")
    assert state.read_last(path) == "dns"


def test_overwrite(tmp_path):
    path = tmp_path / "last.txt"
    state.write_last(path, "tcp")
    state.write_last(path, "(tcp) and (udp)")
    assert state.read_last(path) == "(tcp) and (udp)"


def test_blank_file_reads_as_none(tmp_path):
    path = tmp_path / "last.txt"
    path.write_text("   \n", encoding="utf-8")
    assert state.read_last(path) is None


def test_write_is_best_effort(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    target = blocker / "sub" / "last.txt"  # parent is a file: mkdir fails
    state.write_last(target, "dns")  # must not raise
    assert state.read_last(target) is None
