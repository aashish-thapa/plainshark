"""Execution-based scoring: compare the packet SET a filter selects, not its text.

This module is pure and has no dependency on tshark or any adapter. It is the
heart of the benchmark: two different filter strings that select the same frames
are equally correct.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Optional

FrameSet = frozenset  # frozenset[int] of frame numbers


@dataclass(frozen=True)
class Score:
    """The grade for one candidate filter against one task.

    `valid` is False when the candidate filter failed to compile or execute.
    `exact` is the headline pass/fail. The rest are partial-credit diagnostics.
    """

    valid: bool
    exact: bool
    precision: float
    recall: float
    f1: float

    @classmethod
    def invalid(cls) -> "Score":
        return cls(valid=False, exact=False, precision=0.0, recall=0.0, f1=0.0)


def score_sets(candidate: Optional[FrameSet], reference: FrameSet) -> Score:
    """Grade one candidate frame set against one reference frame set.

    `candidate is None` means the filter was invalid (did not compile/run).
    A reference set must be non-empty: a task whose ground truth is "no frames"
    (or "all frames") is trivially gamed by a match-none/match-all filter and is
    not allowed into the benchmark.
    """
    if not reference:
        raise ValueError(
            "reference set is empty; trivial ground truth is not a valid task"
        )
    if candidate is None:
        return Score.invalid()

    intersection = len(candidate & reference)
    precision = intersection / len(candidate) if candidate else 0.0
    recall = intersection / len(reference)
    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall) > 0
        else 0.0
    )
    return Score(
        valid=True,
        exact=candidate == reference,
        precision=precision,
        recall=recall,
        f1=f1,
    )


def score_against_references(
    candidate: Optional[FrameSet], references: Iterable[FrameSet]
) -> Score:
    """Grade a candidate against several acceptable reference sets.

    A task may carry more than one correct filter phrasing. The candidate passes
    (`exact`) if it matches ANY reference set; partial-credit numbers are reported
    against the reference it matches best.
    """
    reference_list = list(references)
    if not reference_list:
        raise ValueError("at least one reference set is required")

    best = Score.invalid()
    exact = False
    for reference in reference_list:
        current = score_sets(candidate, reference)
        if current.exact:
            exact = True
        if current.f1 >= best.f1:
            best = current

    return Score(
        valid=best.valid,
        exact=exact,
        precision=best.precision,
        recall=best.recall,
        f1=best.f1,
    )
