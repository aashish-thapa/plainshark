from __future__ import annotations

import pytest

from plainshark import __version__, cli


def test_version_flag_prints_and_exits(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_unknown_command_errors():
    with pytest.raises(SystemExit):
        cli.main(["frobnicate"])


class _StubProvider:
    name = "stub"

    def __init__(self, answer):
        self._answer = answer
        self.calls = 0

    def generate(self, prompt: str, tool: str) -> str:
        self.calls += 1
        return self._answer


def _install_stub(monkeypatch, tmp_path, answer):
    monkeypatch.setattr(cli, "_ASK_CACHE", tmp_path / "ask-cache.json")
    monkeypatch.setattr(cli, "_LAST_FILTER", tmp_path / "last-filter.txt")
    # the stub provider needs no real server; never try to auto-start one
    monkeypatch.setattr(cli.server, "ensure_running", lambda *a, **k: None)
    stub = _StubProvider(answer)
    monkeypatch.setattr(cli, "build_provider", lambda name, config: stub)
    return stub


def test_ask_caches_the_second_call(tmp_path, monkeypatch, capsys):
    stub = _install_stub(monkeypatch, tmp_path, "tcp.port == 443")
    assert cli.main(["ask", "-q", "https"]) == 0
    assert cli.main(["ask", "-q", "https"]) == 0
    assert stub.calls == 1  # second answer came from the cache
    assert capsys.readouterr().out.count("tcp.port == 443") == 2


def test_ask_no_cache_always_calls_the_model(tmp_path, monkeypatch):
    stub = _install_stub(monkeypatch, tmp_path, "tcp")
    cli.main(["ask", "-q", "--no-cache", "tcp"])
    cli.main(["ask", "-q", "--no-cache", "tcp"])
    assert stub.calls == 2


def test_ask_does_not_cache_an_abstention(tmp_path, monkeypatch):
    stub = _install_stub(monkeypatch, tmp_path, "")  # provider abstains
    cli.main(["ask", "-q", "mystery"])
    cli.main(["ask", "-q", "mystery"])
    assert stub.calls == 2  # empty result was never cached


class _EchoProvider:
    """Returns the prompt verbatim, so a test can see composition at work."""

    name = "echo"

    def generate(self, prompt: str, tool: str) -> str:
        return prompt


def _install_echo(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "_ASK_CACHE", tmp_path / "ask-cache.json")
    monkeypatch.setattr(cli, "_LAST_FILTER", tmp_path / "last-filter.txt")
    monkeypatch.setattr(cli.server, "ensure_running", lambda *a, **k: None)
    monkeypatch.setattr(cli, "build_provider", lambda name, config: _EchoProvider())


def test_refine_not_composes_onto_last_filter(tmp_path, monkeypatch, capsys):
    _install_echo(monkeypatch, tmp_path)
    assert cli.main(["ask", "-q", "dns"]) == 0
    assert cli.main(["ask", "-q", "--not", "tcp.port == 443"]) == 0
    lines = capsys.readouterr().out.strip().splitlines()
    assert lines[0] == "dns"
    assert lines[1] == "(dns) and not (tcp.port == 443)"


def test_refine_and_builds_on_the_running_filter(tmp_path, monkeypatch, capsys):
    _install_echo(monkeypatch, tmp_path)
    cli.main(["ask", "-q", "tcp"])
    cli.main(["ask", "-q", "--and", "ip.addr == 10.0.0.5"])
    last = (tmp_path / "last-filter.txt").read_text(encoding="utf-8")
    assert last == "(tcp) and (ip.addr == 10.0.0.5)"


def test_refine_without_prior_filter_fails(tmp_path, monkeypatch):
    _install_echo(monkeypatch, tmp_path)
    assert cli.main(["ask", "-q", "--and", "tcp"]) == 1  # nothing to refine yet
