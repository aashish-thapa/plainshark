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
