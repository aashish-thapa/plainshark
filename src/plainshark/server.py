"""Lifecycle for a local llama.cpp model server.

`ask`/`grep`/`watch` need a model endpoint. Rather than make the user start
`plainshark serve` in another terminal first, we start one on demand and leave it
running, so only the first call pays the model-load cost and every call after is
instant. This module owns that lifecycle and nothing else — it knows about ports,
processes and a pidfile, never about filters or tshark.
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import urlparse

# A spawner starts a detached server and records its pid. Injectable so the
# lifecycle can be tested without a real llama.cpp on the machine.
Spawn = Callable[[str, str, int, int, Path, Path], None]
# A probe answers "is a server reachable at this base_url?".
Probe = Callable[[str], bool]

_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})


def is_local(base_url: str) -> bool:
    """True if base_url points at this machine (so we may start a server for it)."""
    return (urlparse(base_url).hostname or "").lower() in _LOCAL_HOSTS


def _port_of(base_url: str) -> int:
    return urlparse(base_url).port or 8081


def is_up(base_url: str, timeout: float = 2.0) -> bool:
    """True if an OpenAI-compatible server answers at base_url.

    Any HTTP response (even 4xx) means something is listening; only a connection
    failure counts as down.
    """
    url = base_url.rstrip("/") + "/models"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return resp.status < 500
    except urllib.error.HTTPError:
        return True
    except (urllib.error.URLError, OSError):
        return False


def pidfile(cache_dir: Path) -> Path:
    return cache_dir / "server.pid"


def _read_pid(path: Path) -> Optional[int]:
    try:
        return int(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def _spawn_detached(
    binary: str, model_path: str, port: int, ctx: int, log_path: Path, pid_path: Path
) -> None:
    """Start llama-server as a background process that outlives this CLI invocation."""
    log = open(log_path, "ab")
    kwargs: dict = {"stdout": log, "stderr": log, "stdin": subprocess.DEVNULL}
    if os.name == "posix":
        kwargs["start_new_session"] = True  # detach from our process group
    else:  # pragma: no cover - Windows path
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    proc = subprocess.Popen(
        [binary, "-m", str(model_path), "--port", str(port),
         "--jinja", "-c", str(ctx), "--no-webui"],
        **kwargs,
    )
    pid_path.write_text(str(proc.pid), encoding="utf-8")


def ensure_running(
    base_url: str,
    model_path: str,
    *,
    cache_dir: Path,
    binary: str = "llama-server",
    ctx: int = 2048,
    wait: float = 90.0,
    log_name: str = "server.log",
    probe: Probe = is_up,
    spawn: Optional[Spawn] = None,
) -> Optional[str]:
    """Make sure a model server answers at base_url.

    Returns None once a server is reachable (whether it was already up or we
    started it), or a short human-readable reason it could not be started — the
    caller decides how to surface that. Never raises for the expected failures
    (missing binary, missing model, slow start).
    """
    if probe(base_url):
        return None

    resolved = binary if spawn is not None else shutil.which(binary)
    if resolved is None:
        return f"{binary} (llama.cpp) not found on PATH"
    if not Path(model_path).exists():
        return f"model not found: {model_path} — run: plainshark setup --repo <hf-repo>"

    cache_dir.mkdir(parents=True, exist_ok=True)
    (spawn or _spawn_detached)(
        resolved, model_path, _port_of(base_url), ctx,
        cache_dir / log_name, pidfile(cache_dir),
    )

    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        if probe(base_url):
            return None
        time.sleep(0.5)
    return f"model server did not become ready within {int(wait)}s (see {cache_dir / log_name})"


def status(cache_dir: Path, base_url: str) -> str:
    """One-line description of the tracked server's state."""
    up = is_up(base_url)
    pid = _read_pid(pidfile(cache_dir))
    where = f" at {base_url}"
    if up:
        return f"server up{where}" + (f" (tracked pid {pid})" if pid and _alive(pid) else "")
    if pid and _alive(pid):
        return f"server process {pid} is running but not answering{where} yet"
    return "no server running"


def stop(cache_dir: Path) -> str:
    """Stop the tracked background server, if any."""
    path = pidfile(cache_dir)
    pid = _read_pid(path)
    if pid is None:
        return "no tracked server to stop"
    if not _alive(pid):
        path.unlink(missing_ok=True)
        return "server not running (cleared stale pidfile)"
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError as exc:
        return f"could not stop server (pid {pid}): {exc}"
    path.unlink(missing_ok=True)
    return f"stopped server (pid {pid})"
