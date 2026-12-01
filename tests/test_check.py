from __future__ import annotations

from typing import Optional

from plainshark.runner import check_tasks
from plainshark.scoring import FrameSet
from plainshark.task import Task


class FakeAdapter:
    """An adapter that returns canned frame sets, so `check_tasks` is testable
    without tshark installed."""

    name = "fake"

    def __init__(self, mapping):
        self._mapping = mapping

    def select(self, filter_str: str, fixture_path: str) -> Optional[FrameSet]:
        return self._mapping.get(filter_str)  # None when the filter is "invalid"


def _build(adapter):
    return lambda tool: adapter


def _task(refs, fixture="fixtures/x.pcap"):
    return Task(
        id="t",
        prompt="p",
        tool="fake",
        fixture=fixture,
        reference_filters=tuple(refs),
        stratum="L1",
    )


def _with_fixture(tmp_path):
    (tmp_path / "fixtures").mkdir(parents=True, exist_ok=True)
    (tmp_path / "fixtures" / "x.pcap").write_bytes(b"")
    return tmp_path


def test_nontrivial_reference_passes(tmp_path):
    root = _with_fixture(tmp_path)
    adapter = FakeAdapter({"frame": frozenset({1, 2, 3}), "good": frozenset({2})})
    result = check_tasks([_task(["good"])], root, build=_build(adapter))[0]
    assert result.ok


def test_noncompiling_reference_fails(tmp_path):
    root = _with_fixture(tmp_path)
    adapter = FakeAdapter({"frame": frozenset({1, 2, 3})})  # "bad" -> None
    result = check_tasks([_task(["bad"])], root, build=_build(adapter))[0]
    assert not result.ok and "compile" in result.problem


def test_empty_reference_fails(tmp_path):
    root = _with_fixture(tmp_path)
    adapter = FakeAdapter({"frame": frozenset({1, 2, 3}), "empty": frozenset()})
    result = check_tasks([_task(["empty"])], root, build=_build(adapter))[0]
    assert not result.ok and "no frames" in result.problem


def test_match_all_reference_fails(tmp_path):
    root = _with_fixture(tmp_path)
    everything = frozenset({1, 2, 3})
    adapter = FakeAdapter({"frame": everything, "all": everything})
    result = check_tasks([_task(["all"])], root, build=_build(adapter))[0]
    assert not result.ok and "every frame" in result.problem


def test_missing_fixture_fails(tmp_path):
    adapter = FakeAdapter({"frame": frozenset({1, 2, 3}), "good": frozenset({2})})
    result = check_tasks([_task(["good"])], tmp_path, build=_build(adapter))[0]
    assert not result.ok and "fixture not found" in result.problem
