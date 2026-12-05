from __future__ import annotations

from typing import Optional

from plainshark.runner import run, summarize
from plainshark.scoring import FrameSet
from plainshark.task import Task


class FakeAdapter:
    """Canned frame sets so the runner is testable without tshark."""

    name = "fake"

    def __init__(self, mapping):
        self._mapping = mapping

    def select(self, filter_str: str, fixture_path: str) -> Optional[FrameSet]:
        return self._mapping.get(filter_str)  # None == "did not compile"


class FakeProvider:
    name = "fake-provider"

    def __init__(self, answer):
        self._answer = answer

    def generate(self, prompt: str, tool: str) -> str:
        if isinstance(self._answer, Exception):
            raise self._answer
        return self._answer


def _build(adapter):
    return lambda tool: adapter


def _task(refs, task_id="t"):
    return Task(
        id=task_id,
        prompt="p",
        tool="fake",
        fixture="fixtures/x.pcap",
        reference_filters=tuple(refs),
        stratum="L1",
    )


def _with_fixture(tmp_path):
    (tmp_path / "fixtures").mkdir(parents=True, exist_ok=True)
    (tmp_path / "fixtures" / "x.pcap").write_bytes(b"")
    return tmp_path


def test_exact_match_passes(tmp_path):
    root = _with_fixture(tmp_path)
    adapter = FakeAdapter({"ref": frozenset({1, 2}), "cand": frozenset({1, 2})})
    result = run([_task(["ref"])], FakeProvider("cand"), root, build=_build(adapter))[0]
    assert result.score.exact and result.score.f1 == 1.0 and result.error is None


def test_partial_match_is_graded_but_not_exact(tmp_path):
    root = _with_fixture(tmp_path)
    adapter = FakeAdapter({"ref": frozenset({1, 2, 3}), "cand": frozenset({1, 2})})
    result = run([_task(["ref"])], FakeProvider("cand"), root, build=_build(adapter))[0]
    assert not result.score.exact
    assert result.score.recall == 2 / 3 and result.error is None


def test_invalid_candidate_is_graded_as_a_fail(tmp_path):
    root = _with_fixture(tmp_path)
    adapter = FakeAdapter({"ref": frozenset({1, 2})})  # "cand" -> None
    result = run([_task(["ref"])], FakeProvider("cand"), root, build=_build(adapter))[0]
    assert not result.score.valid and not result.score.exact
    assert result.error is None  # it ran; the model just produced a bad filter


def test_noncompiling_reference_is_an_error_not_a_grade(tmp_path):
    root = _with_fixture(tmp_path)
    adapter = FakeAdapter({"cand": frozenset({1})})  # "ref" -> None
    result = run([_task(["ref"])], FakeProvider("cand"), root, build=_build(adapter))[0]
    assert result.error is not None and "compile" in result.error


def test_provider_failure_becomes_a_task_error(tmp_path):
    root = _with_fixture(tmp_path)
    adapter = FakeAdapter({"ref": frozenset({1, 2})})
    provider = FakeProvider(RuntimeError("unreachable endpoint"))
    result = run([_task(["ref"])], provider, root, build=_build(adapter))[0]
    assert result.error is not None and "unreachable" in result.error
    assert not result.score.exact


def test_summarize_counts_graded_and_exact(tmp_path):
    root = _with_fixture(tmp_path)
    adapter = FakeAdapter(
        {"ref": frozenset({1, 2}), "hit": frozenset({1, 2}), "miss": frozenset({9})}
    )
    results = run(
        [_task(["ref"], "a"), _task(["ref"], "b")],
        FakeProvider("hit"),
        root,
        build=_build(adapter),
    )
    summary = summarize(results)
    assert summary.total == 2 and summary.graded == 2 and summary.exact == 2
    assert "L1" in summary.by_stratum
