"""Compose atomic display filters into boolean expressions.

The model only ever emits one atomic filter. Refinement — narrowing or widening a
previous result — is the CLI's job, done here. Keeping composition pure and in one
place means the model never has to get compound boolean logic right for
`X and not Y` to work: it writes the atoms, this writes the boolean.
"""
from __future__ import annotations

OPS = frozenset({"and", "or", "and not"})


def _wrap(expr: str) -> str:
    """Parenthesize an atom so operator precedence can never reorder a composition."""
    return f"({expr.strip()})"


def combine(base: str, addition: str, op: str) -> str:
    """Combine a prior filter `base` with a new atom `addition` under `op`.

    `op` is one of OPS. With an empty `base` there is nothing to build on, so the
    result is just the addition (or its negation for `and not`); with an empty
    `addition` the base is returned unchanged.
    """
    if op not in OPS:
        raise ValueError(f"unknown compose op: {op!r}; expected one of {sorted(OPS)}")
    base, addition = base.strip(), addition.strip()
    if not addition:
        return base
    if not base:
        return f"not {_wrap(addition)}" if op == "and not" else addition
    return f"{_wrap(base)} {op} {_wrap(addition)}"
