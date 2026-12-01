from __future__ import annotations

import pytest

from plainshark.scoring import Score, score_against_references, score_sets


def test_exact_match_scores_perfectly():
    score = score_sets(frozenset({1, 2, 3}), frozenset({1, 2, 3}))
    assert score.exact
    assert score.valid
    assert score.precision == 1.0
    assert score.recall == 1.0
    assert score.f1 == 1.0


def test_partial_overlap_is_not_exact():
    # candidate {1,2,3,4}, reference {1,2,3,5}: 3 correct of 4 predicted / 4 actual
    score = score_sets(frozenset({1, 2, 3, 4}), frozenset({1, 2, 3, 5}))
    assert not score.exact
    assert score.valid
    assert score.precision == pytest.approx(0.75)
    assert score.recall == pytest.approx(0.75)
    assert score.f1 == pytest.approx(0.75)


def test_invalid_candidate_is_a_failure():
    score = score_sets(None, frozenset({1}))
    assert not score.valid
    assert not score.exact
    assert score.f1 == 0.0


def test_empty_candidate_matches_nothing():
    score = score_sets(frozenset(), frozenset({1, 2}))
    assert score.valid
    assert not score.exact
    assert score.precision == 0.0
    assert score.recall == 0.0


def test_trivial_reference_is_rejected():
    with pytest.raises(ValueError):
        score_sets(frozenset({1}), frozenset())


def test_passes_if_it_matches_any_reference():
    candidate = frozenset({1, 2})
    references = [frozenset({9, 9}), frozenset({1, 2})]
    score = score_against_references(candidate, references)
    assert score.exact


def test_partial_credit_uses_best_reference():
    candidate = frozenset({1, 2, 3})
    references = [frozenset({7, 8}), frozenset({1, 2, 9})]  # best overlap is the 2nd
    score = score_against_references(candidate, references)
    assert not score.exact
    assert score.f1 == pytest.approx(2 / 3)


def test_score_against_references_requires_at_least_one():
    with pytest.raises(ValueError):
        score_against_references(frozenset({1}), [])


def test_invalid_class_helper():
    assert Score.invalid() == Score(False, False, 0.0, 0.0, 0.0)
