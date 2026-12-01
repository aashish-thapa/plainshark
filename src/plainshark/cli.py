"""Command line entry point: validate the task set, or score a provider against it."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List

from .providers import PROVIDER_BUILDERS, ProviderConfig, build_provider
from .runner import TaskResult, check_tasks, run, summarize
from .task import TaskError, load_tasks


def _tasks_dir(content_root: Path) -> Path:
    return content_root / "tasks"


def cmd_validate(args: argparse.Namespace) -> int:
    content_root = Path(args.content)
    try:
        tasks = load_tasks(_tasks_dir(content_root))
    except (TaskError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    by_stratum: dict[str, int] = {}
    for task in tasks:
        by_stratum[task.stratum] = by_stratum.get(task.stratum, 0) + 1

    print(f"ok: loaded {len(tasks)} task(s) from {_tasks_dir(content_root)}")
    for stratum in sorted(by_stratum):
        print(f"  {stratum}: {by_stratum[stratum]}")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    """Execution-level check: every reference compiles and is non-trivial.

    Needs tshark and the fixtures present. This is the gate CI runs.
    """
    content_root = Path(args.content)
    try:
        tasks = load_tasks(_tasks_dir(content_root))
    except (TaskError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    results = check_tasks(tasks, content_root)
    failures = [r for r in results if not r.ok]
    for result in results:
        mark = "ok  " if result.ok else "FAIL"
        suffix = "" if result.ok else f"  <- {result.problem}"
        print(f"{mark} {result.task_id}{suffix}")

    print(f"\n{len(results) - len(failures)}/{len(results)} task(s) check out")
    return 1 if failures else 0


def cmd_score(args: argparse.Namespace) -> int:
    content_root = Path(args.content)
    try:
        tasks = load_tasks(_tasks_dir(content_root))
    except (TaskError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    config = ProviderConfig(
        base_url=args.base_url,
        model=args.model,
        api_key_env=args.api_key_env,
        timeout=args.timeout,
    )
    provider = build_provider(args.provider, config)
    results = run(tasks, provider, content_root)
    _print_results(results, provider.name)
    return 0


def _print_results(results: List[TaskResult], provider_name: str) -> None:
    summary = summarize(results)
    print(f"\nprovider: {provider_name}")
    print(f"{'task':<28} {'stratum':<8} {'exact':<6} {'f1':<6} note")
    print("-" * 64)
    for result in results:
        note = result.error or ("" if result.score.exact else result.candidate)
        exact = "PASS" if result.score.exact else ("ERR" if result.error else "fail")
        print(
            f"{result.task_id:<28} {result.stratum:<8} {exact:<6} "
            f"{result.score.f1:<6.2f} {note[:40]}"
        )

    print("-" * 64)
    if summary.graded:
        print(
            f"exact-match: {summary.exact}/{summary.graded} "
            f"({summary.exact_rate:.1%})  "
            f"validity: {summary.validity_rate:.1%}  "
            f"mean-F1: {summary.mean_f1:.2f}"
        )
        for stratum, scope in summary.by_stratum.items():
            if scope.graded:
                print(
                    f"  {stratum}: {scope.exact}/{scope.graded} exact "
                    f"({scope.exact_rate:.1%})"
                )
    ungraded = summary.total - summary.graded
    if ungraded:
        print(f"note: {ungraded} task(s) could not be graded (see 'note' column above)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="plainshark",
        description="Execution-graded benchmark for natural-language network filters.",
    )
    parser.add_argument(
        "--content",
        default="content",
        help="path to the content directory (tasks + fixtures); default: ./content",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("validate", help="load and validate the task set (shape only)")
    sub.add_parser(
        "check", help="verify references compile and are non-trivial (needs tshark)"
    )

    score = sub.add_parser("score", help="score a provider against the task set")
    score.add_argument(
        "--provider",
        default="naive",
        choices=sorted(PROVIDER_BUILDERS),
        help="which candidate provider to grade (default: naive)",
    )
    defaults = ProviderConfig()
    score.add_argument(
        "--base-url",
        default=defaults.base_url,
        help="OpenAI-compatible endpoint (e.g. http://localhost:11434/v1 for Ollama)",
    )
    score.add_argument(
        "--model",
        default=defaults.model,
        help="model id to request from the endpoint",
    )
    score.add_argument(
        "--api-key-env",
        default=defaults.api_key_env,
        help="env var holding the API key; local endpoints can ignore it",
    )
    score.add_argument(
        "--timeout",
        type=float,
        default=defaults.timeout,
        help="per-call timeout in seconds (raise it for slow local CPU inference)",
    )

    return parser


def main(argv: List[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "validate":
        return cmd_validate(args)
    if args.command == "check":
        return cmd_check(args)
    if args.command == "score":
        return cmd_score(args)
    parser.error(f"unknown command: {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
