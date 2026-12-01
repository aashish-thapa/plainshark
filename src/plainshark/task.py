"""A benchmark task and how to load it from the community content layer.

A task is data, not code. Contributors add tasks as JSON files under
`content/tasks/`; they never touch the engine. Loading validates the shape so a
malformed task cannot enter a run.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import List

STRATA = frozenset({"L1", "L2", "L3", "L4", "L5"})


@dataclass(frozen=True)
class Task:
    """One natural-language request plus its executable ground truth.

    The reference filters are the label: run any one against `fixture` and the
    frames it selects ARE the correct answer. `reference_filters` must be
    non-empty, and each is an alternative correct phrasing of the same intent.
    """

    id: str
    prompt: str
    tool: str
    fixture: str
    reference_filters: tuple[str, ...]
    stratum: str


class TaskError(ValueError):
    """Raised when a task file is malformed."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise TaskError(message)


def task_from_dict(data: dict, *, source: str) -> Task:
    _require(isinstance(data, dict), f"{source}: task must be a JSON object")
    for field in ("id", "prompt", "tool", "fixture", "reference_filters", "stratum"):
        _require(field in data, f"{source}: missing required field '{field}'")

    references = data["reference_filters"]
    _require(
        isinstance(references, list) and len(references) > 0,
        f"{source}: 'reference_filters' must be a non-empty list",
    )
    _require(
        all(isinstance(r, str) and r.strip() for r in references),
        f"{source}: every reference filter must be a non-empty string",
    )
    _require(
        data["stratum"] in STRATA,
        f"{source}: 'stratum' must be one of {sorted(STRATA)}",
    )
    _require(
        isinstance(data["prompt"], str) and data["prompt"].strip(),
        f"{source}: 'prompt' must be a non-empty string",
    )

    return Task(
        id=str(data["id"]),
        prompt=data["prompt"],
        tool=str(data["tool"]),
        fixture=str(data["fixture"]),
        reference_filters=tuple(references),
        stratum=str(data["stratum"]),
    )


def load_task(path: Path) -> Task:
    text = path.read_text(encoding="utf-8")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise TaskError(f"{path}: invalid JSON: {exc}") from exc
    return task_from_dict(data, source=str(path))


def load_tasks(tasks_dir: Path) -> List[Task]:
    """Load every `*.json` task under `tasks_dir`, sorted by id for stable runs."""
    tasks = [load_task(p) for p in sorted(tasks_dir.glob("*.json"))]
    seen: set[str] = set()
    for task in tasks:
        _require(task.id not in seen, f"duplicate task id: {task.id}")
        seen.add(task.id)
    return tasks
