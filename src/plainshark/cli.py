"""Command line entry point: ask for a filter, grep a pcap, or run the benchmark."""
from __future__ import annotations

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path
from typing import List, Optional

CACHE_DIR = Path.home() / ".cache" / "plainshark"

from . import __version__, cache, compose, server, state
from .display import (
    COLUMNS,
    Packet,
    TsharkNotFound,
    format_packets,
    matching_packets,
    stream_header,
    stream_row,
    validate_filter,
)
from .providers import PROVIDER_BUILDERS, ProviderConfig, build_provider
from .providers.openai_compat import ProviderCallError
from .runner import TaskResult, check_tasks, run, summarize
from .task import TaskError, load_tasks

TOOL = "wireshark-display-filter"
LOCAL_ENDPOINT = "http://localhost:8081/v1"


def _tasks_dir(content_root: Path) -> Path:
    return content_root / "tasks"


def _endpoint_config(args: argparse.Namespace) -> ProviderConfig:
    return ProviderConfig(
        base_url=args.base_url,
        model=args.model,
        api_key_env=args.api_key_env,
        timeout=args.timeout,
    )


def _add_endpoint_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--base-url", default=LOCAL_ENDPOINT,
                        help=f"OpenAI-compatible model endpoint (default: {LOCAL_ENDPOINT})")
    parser.add_argument("--model", default="plainshark", help="model name to request")
    parser.add_argument("--api-key-env", default="PLAINSHARK_KEY",
                        help="env var holding an API key; local endpoints ignore it")
    parser.add_argument("--timeout", type=float, default=60.0, help="per-call timeout (s)")
    parser.add_argument("--no-autoserve", action="store_true",
                        help="don't auto-start a local model server if one isn't running")


def _add_compose_args(parser: argparse.ArgumentParser) -> None:
    """Flags that fold this query into the last one as a boolean refinement."""
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--and", dest="compose_op", action="store_const", const="and",
                       help="narrow: AND this with your last filter")
    group.add_argument("--or", dest="compose_op", action="store_const", const="or",
                       help="widen: OR this with your last filter")
    group.add_argument("--not", dest="compose_op", action="store_const", const="and not",
                       help="exclude: AND-NOT this with your last filter")
    parser.set_defaults(compose_op=None)


_ASK_CACHE = CACHE_DIR / "ask-cache.json"
_LAST_FILTER = CACHE_DIR / "last-filter.txt"


def _autoserve_enabled(args: argparse.Namespace) -> bool:
    if getattr(args, "no_autoserve", False) or os.environ.get("PLAINSHARK_NO_AUTOSERVE"):
        return False
    return server.is_local(args.base_url)


def _resolve_filter(
    args: argparse.Namespace, query: str, *, use_cache: bool = False
) -> Optional[str]:
    """Translate `query` to a filter, optionally composing it onto the last one.

    A `--and/--or/--not` flag folds the new atom into the previously stored filter;
    otherwise the filter stands alone. Either way the result becomes the new "last
    filter" so the next refinement has something to build on.
    """
    atom = _translate(args, query, use_cache=use_cache)
    if atom is None:
        return None

    op = getattr(args, "compose_op", None)
    if op:
        last = state.read_last(_LAST_FILTER)
        if not last:
            print("nothing to refine yet — run a plain query first.", file=sys.stderr)
            return None
        combined = compose.combine(last, atom, op)
    else:
        combined = atom

    if combined:
        state.write_last(_LAST_FILTER, combined)
    return combined


def _translate(
    args: argparse.Namespace, query: str, *, use_cache: bool = False
) -> Optional[str]:
    if use_cache:
        hit = cache.load(_ASK_CACHE, query, args.model, args.base_url)
        if hit is not None:
            return hit
    if _autoserve_enabled(args):
        reason = server.ensure_running(args.base_url, _default_model(), cache_dir=CACHE_DIR)
        if reason:
            print(f"error: {reason}", file=sys.stderr)
            print("or start one yourself:  plainshark serve", file=sys.stderr)
            return None
    provider = build_provider("openai", _endpoint_config(args))
    try:
        result = provider.generate(query, TOOL)
    except ProviderCallError as exc:
        print(f"error: could not reach the model ({exc}).", file=sys.stderr)
        print("is the server running?  ->  plainshark serve", file=sys.stderr)
        return None
    if use_cache and result:  # never cache an abstention
        cache.store(_ASK_CACHE, query, args.model, args.base_url, result)
    return result


def _invalid_filter(filter_str: str) -> bool:
    """Print a clear message and return True if the model's filter is invalid."""
    problem = validate_filter(filter_str)
    if problem:
        print(f"the model produced a filter Wireshark rejects: {filter_str!r}", file=sys.stderr)
        print("  try rephrasing — e.g. for HTTPS ask for 'TLS traffic' or 'port 443'.",
              file=sys.stderr)
        return True
    return False


def _default_model() -> str:
    cached = CACHE_DIR / "model.gguf"
    if cached.exists():
        return str(cached)
    return "training/out/plainshark-ft-q4.gguf"


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def cmd_setup(args: argparse.Namespace) -> int:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    dest = CACHE_DIR / "model.gguf"
    url = f"https://huggingface.co/{args.repo}/resolve/main/{args.file}"
    print(f"downloading {url}", file=sys.stderr)

    def progress(block, block_size, total):
        if total > 0:
            pct = min(100, block * block_size * 100 // total)
            print(f"\r  {pct:3d}%", end="", file=sys.stderr)

    # Download to a sibling temp file and promote it only once the transfer (and
    # any checksum) succeeds: an interrupted download must never leave a partial
    # model where `serve` would try to load it.
    fd, tmp_name = tempfile.mkstemp(dir=CACHE_DIR, suffix=".part")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        urllib.request.urlretrieve(url, tmp_path, reporthook=progress)
        if args.sha256:
            actual = _sha256(tmp_path)
            if actual.lower() != args.sha256.lower():
                print(f"\nchecksum mismatch: expected {args.sha256}, got {actual}",
                      file=sys.stderr)
                return 1
        os.replace(tmp_path, dest)
    except Exception as exc:
        print(f"\ndownload failed: {exc}", file=sys.stderr)
        return 1
    finally:
        tmp_path.unlink(missing_ok=True)  # no-op once promoted by os.replace
    print(f"\nmodel ready: {dest}\nnow run:  plainshark serve")
    return 0


def cmd_watch(args: argparse.Namespace) -> int:
    tshark = shutil.which("tshark")
    if tshark is None:
        print("tshark not found on PATH (needed for live capture).", file=sys.stderr)
        return 1

    query = " ".join(args.query)
    filter_str = _resolve_filter(args, query)
    if filter_str is None:
        return 1
    if _invalid_filter(filter_str):  # don't start a doomed capture
        return 2

    # Default to capturing ALL interfaces on Linux (`-i any`) so `watch` just works
    # regardless of which interface traffic is on. tshark's own default often picks
    # an idle NIC. macOS libpcap has no "any", so fall back to tshark's default there.
    iface = args.iface or ("any" if sys.platform.startswith("linux") else None)
    print(f"# watching {iface or 'default interface'}: {query}  ->  {filter_str}   "
          f"(Ctrl-C to stop)", file=sys.stderr)

    cmd = [tshark, "-l"]
    if iface:
        cmd += ["-i", iface]
    cmd += ["-Y", filter_str, "-T", "fields", "-E", "separator=/t"]
    for column in COLUMNS:
        cmd += ["-e", column]

    # Send tshark's stderr to a temp file rather than a pipe we never drain during
    # the loop: on a chatty capture a full pipe buffer would block tshark and stall
    # the stream. We read the file once, after the capture ends.
    stderr_buf = tempfile.TemporaryFile(mode="w+")
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=stderr_buf, text=True, bufsize=1)
    print(stream_header())
    print("listening… (no matches yet; Ctrl-C to stop)", file=sys.stderr)
    matched = 0
    try:
        for line in proc.stdout:
            parts = line.rstrip("\n").split("\t")
            parts += [""] * (len(COLUMNS) - len(parts))
            print(stream_row(Packet(*[p.strip() for p in parts[: len(COLUMNS)]])), flush=True)
            matched += 1
            if args.count and matched >= args.count:
                break
    except KeyboardInterrupt:
        pass
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()

    try:
        if matched == 0:
            stderr_buf.seek(0)
            err = stderr_buf.read().strip()
            if err and any(w in err.lower() for w in ("permission", "dumpcap", "couldn't", "no such")):
                print(err, file=sys.stderr)
                print("live capture needs privileges — on NixOS enable programs.wireshark "
                      "and add your user to the 'wireshark' group, or run with sudo.", file=sys.stderr)
                return 1
    finally:
        stderr_buf.close()
    print(f"\n{matched} packet(s)", file=sys.stderr)
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    local_url = f"http://localhost:{args.port}/v1"
    if args.stop:
        print(server.stop(CACHE_DIR))
        return 0
    if args.status:
        print(server.status(CACHE_DIR, local_url))
        return 0

    binary = shutil.which("llama-server")
    if binary is None:
        print("llama-server (llama.cpp) not found on PATH.", file=sys.stderr)
        print("  NixOS: ./scripts/serve.sh", file=sys.stderr)
        print("  else:  install llama.cpp, then rerun", file=sys.stderr)
        return 1
    model_path = args.model_path or _default_model()
    if not Path(model_path).exists():
        print(f"model not found: {model_path}", file=sys.stderr)
        print("run 'plainshark setup --repo <hf-repo>' to download it.", file=sys.stderr)
        return 1
    args.model_path = model_path
    print(f"serving {args.model_path} on :{args.port}", file=sys.stderr)
    os.execv(binary, [binary, "-m", args.model_path, "--port", str(args.port),
                      "--jinja", "-c", "2048", "--no-webui"])
    return 0  # unreachable


def cmd_ask(args: argparse.Namespace) -> int:
    query = " ".join(args.query)
    filter_str = _resolve_filter(args, query, use_cache=not args.no_cache)
    if filter_str is None:
        return 1
    if args.quiet:
        print(filter_str)
    else:
        print(f"{query}  ->  {filter_str}")
    _invalid_filter(filter_str)  # warn on stderr, but still print the filter
    return 0


def cmd_grep(args: argparse.Namespace) -> int:
    if not Path(args.pcap).exists():
        print(f"no such capture file: {args.pcap}", file=sys.stderr)
        print("point it at a real .pcap — e.g. content/fixtures/real/udp.pcap, or "
              "record one with:  tshark -w mycapture.pcap", file=sys.stderr)
        return 1

    query = " ".join(args.query)
    filter_str = _resolve_filter(args, query)
    if filter_str is None:
        return 1
    if _invalid_filter(filter_str):
        return 2
    print(f"# {query}  ->  {filter_str}", file=sys.stderr)

    try:
        packets = matching_packets(str(args.pcap), filter_str)
    except TsharkNotFound as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if packets is None:
        print(f"that filter did not run (the model may have produced an invalid "
              f"field): {filter_str}", file=sys.stderr)
        return 2
    if not packets:
        print("no packets matched.")
        return 0
    print(format_packets(packets))
    print(f"\n{len(packets)} packet(s)")
    return 0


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
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    parser.add_argument(
        "--content",
        default="content",
        help="path to the content directory (tasks + fixtures); default: ./content",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    ask = sub.add_parser("ask", help="translate plain English into a display filter")
    ask.add_argument("query", nargs="+", help="what you want, in plain English")
    ask.add_argument("-q", "--quiet", action="store_true",
                     help="print only the filter (for scripting / $(...))")
    ask.add_argument("--no-cache", action="store_true",
                     help="skip the on-disk cache and always ask the model")
    _add_compose_args(ask)
    _add_endpoint_args(ask)

    grep = sub.add_parser("grep", help="find packets in a pcap by describing them")
    grep.add_argument("pcap", help="path to a .pcap / .pcapng file")
    grep.add_argument("query", nargs="+", help="what you want, in plain English")
    _add_compose_args(grep)
    _add_endpoint_args(grep)

    watch = sub.add_parser("watch", help="watch LIVE traffic matching a description")
    watch.add_argument("query", nargs="+", help="what to watch for, in plain English")
    watch.add_argument("-i", "--iface",
                       help="network interface (default: 'any' on Linux — all interfaces)")
    watch.add_argument("-c", "--count", type=int, help="stop after this many matching packets")
    _add_compose_args(watch)
    _add_endpoint_args(watch)

    setup = sub.add_parser("setup", help="download the model from HuggingFace")
    setup.add_argument("--repo", required=True, help="HuggingFace repo id, e.g. you/plainshark-ft")
    setup.add_argument("--file", default="plainshark-ft-q4.gguf", help="GGUF filename in the repo")
    setup.add_argument("--sha256", default=None,
                       help="expected SHA-256 of the GGUF; verified before install")

    serve = sub.add_parser("serve", help="serve the local model (needs llama.cpp)")
    serve.add_argument("--model-path", default=None,
                       help="path to the GGUF model (default: downloaded model, else training/out)")
    serve.add_argument("--port", type=int, default=8081, help="port to serve on")
    serve.add_argument("--status", action="store_true",
                       help="show the auto-started server's state and exit")
    serve.add_argument("--stop", action="store_true",
                       help="stop the auto-started background server and exit")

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
    dispatch = {
        "ask": cmd_ask,
        "grep": cmd_grep,
        "watch": cmd_watch,
        "setup": cmd_setup,
        "serve": cmd_serve,
        "validate": cmd_validate,
        "check": cmd_check,
        "score": cmd_score,
    }
    return dispatch[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
