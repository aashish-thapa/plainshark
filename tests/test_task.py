from __future__ import annotations

from pathlib import Path

import pytest

from plainshark.task import TaskError, load_tasks, task_from_dict

VALID = {
    "id": "t1",
    "prompt": "all HTTP",
    "tool": "wireshark-display-filter",
    "fixture": "fixtures/x.pcap",
    "reference_filters": ["http"],
    "stratum": "L1",
}

CONTENT_TASKS = Path(__file__).resolve().parents[1] / "content" / "tasks"


def test_valid_task_loads():
    task = task_from_dict(dict(VALID), source="test")
    assert task.id == "t1"
    assert task.reference_filters == ("http",)


def test_missing_field_is_rejected():
    broken = dict(VALID)
    del broken["prompt"]
    with pytest.raises(TaskError):
        task_from_dict(broken, source="test")


def test_empty_reference_list_is_rejected():
    broken = dict(VALID, reference_filters=[])
    with pytest.raises(TaskError):
        task_from_dict(broken, source="test")


def test_unknown_stratum_is_rejected():
    broken = dict(VALID, stratum="L9")
    with pytest.raises(TaskError):
        task_from_dict(broken, source="test")


def test_blank_reference_is_rejected():
    broken = dict(VALID, reference_filters=["  "])
    with pytest.raises(TaskError):
        task_from_dict(broken, source="test")


def test_shipped_example_tasks_are_valid():
    tasks = load_tasks(CONTENT_TASKS)
    assert len(tasks) >= 3
    assert len({t.id for t in tasks}) == len(tasks)  # ids unique
