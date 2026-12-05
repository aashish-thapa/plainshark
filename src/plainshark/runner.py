"""Grade providers against a task set, one adapter per tool.

The runner owns orchestration only: it resolves the tool's adapter, computes each
task's ground-truth frame sets from its reference filters, asks the provider for a
candidate, and hands both to the scorer. It holds no scoring logic and no tool
knowledge of its own.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional

from .adapters import Adapter, build_adapter
from .providers import Provider
from .scoring import Score, score_against_references
from .task import Task


@dataclass(frozen=True)
class TaskResult:
    task_id: str
    provider: str
    stratum: str
    candidate: str
    score: Score
    error: Optional[str] = None


@dataclass(frozen=True)
class Summary:
    total: int
    graded: int
    exact: int
    valid: int
    mean_f1: float
    by_stratum: Dict[str, "Summary"]

    @property
    def exact_rate(self) -> float:
        return self.exact / self.graded if self.graded else 0.0

    @property
    def validity_rate(self) -> float:
        return self.valid / self.graded if self.graded else 0.0


def _reference_sets(adapter: Adapter, task: Task, fixture_path: Path):
    sets = []
    for reference in task.reference_filters:
        frames = adapter.select(reference, str(fixture_path))
        if frames is None:
            raise ValueError(f"reference filter does not compile: {reference!r}")
        if not frames:
            raise ValueError(f"reference filter selects no frames: {reference!r}")
        sets.append(frames)
    return sets


def run(
    tasks: List[Task],
    provider: Provider,
    content_root: Path,
    build: Callable[[str], Adapter] = build_adapter,
) -> List[TaskResult]:
    results: List[TaskResult] = []
    adapters: Dict[str, Adapter] = {}

    for task in tasks:
        candidate = ""
        try:
            if task.tool not in adapters:
                adapters[task.tool] = build(task.tool)
            adapter = adapters[task.tool]

            fixture_path = content_root / task.fixture
            if not fixture_path.exists():
                raise FileNotFoundError(f"fixture not found: {fixture_path}")

            references = _reference_sets(adapter, task, fixture_path)
            candidate = provider.generate(task.prompt, task.tool)
            candidate_set = adapter.select(candidate, str(fixture_path))
            score = score_against_references(candidate_set, references)
            results.append(
                TaskResult(task.id, provider.name, task.stratum, candidate, score)
            )
        except Exception as exc:  # one broken task must not abort the run
            results.append(
                TaskResult(
                    task.id,
                    provider.name,
                    task.stratum,
                    candidate,
                    Score.invalid(),
                    error=str(exc),
                )
            )
    return results


def summarize(results: List[TaskResult]) -> Summary:
    return _summarize_scope(results, include_strata=True)


def _summarize_scope(results: List[TaskResult], include_strata: bool) -> Summary:
    graded = [r for r in results if r.error is None]
    graded_count = len(graded)

    by_stratum: Dict[str, Summary] = {}
    if include_strata:
        for stratum in sorted({r.stratum for r in results}):
            subset = [r for r in results if r.stratum == stratum]
            by_stratum[stratum] = _summarize_scope(subset, include_strata=False)

    return Summary(
        total=len(results),
        graded=graded_count,
        exact=sum(1 for r in graded if r.score.exact),
        valid=sum(1 for r in graded if r.score.valid),
        mean_f1=(sum(r.score.f1 for r in graded) / graded_count) if graded_count else 0.0,
        by_stratum=by_stratum,
    )


# Match-all display filter: the `frame` protocol is present in every packet.
_MATCH_ALL = "frame"


@dataclass(frozen=True)
class CheckResult:
    task_id: str
    ok: bool
    problem: Optional[str] = None


def check_tasks(
    tasks: List[Task],
    content_root: Path,
    build: Callable[[str], Adapter] = build_adapter,
) -> List[CheckResult]:
    """Verify every task's ground truth is executable and non-trivial.

    For each reference filter: it must compile, select at least one frame, and
    not select *every* frame. This is the CI gate that keeps a broken or gameable
    task from merging. `build` is injectable so the check is testable without a
    real tool installed.
    """
    results: List[CheckResult] = []
    adapters: Dict[str, Adapter] = {}

    for task in tasks:
        problem = _check_one(task, content_root, adapters, build)
        results.append(CheckResult(task.id, problem is None, problem))
    return results


def _check_one(task, content_root, adapters, build) -> Optional[str]:
    try:
        if task.tool not in adapters:
            adapters[task.tool] = build(task.tool)
        adapter = adapters[task.tool]

        fixture_path = content_root / task.fixture
        if not fixture_path.exists():
            return f"fixture not found: {task.fixture}"

        all_frames = adapter.select(_MATCH_ALL, str(fixture_path))
        if all_frames is None:
            # The match-all filter failed, so tshark itself can't read the fixture
            # (missing/broken tshark, bad env) — not a problem with the references.
            return f"tshark could not read the fixture (check tshark/environment): {task.fixture}"
        for reference in task.reference_filters:
            frames = adapter.select(reference, str(fixture_path))
            if frames is None:
                return f"reference does not compile: {reference!r}"
            if not frames:
                return f"reference selects no frames (trivial): {reference!r}"
            if frames == all_frames:
                return f"reference selects every frame (trivial): {reference!r}"
        return None
    except Exception as exc:  # keep checking the rest of the set
        return str(exc)
