from __future__ import annotations

import json

import pytest

from plainshark.providers import build_provider
from plainshark.providers.openai_compat import (
    OpenAICompatibleProvider,
    ProviderCallError,
    ProviderConfig,
    _extract_filter,
)


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("http", "http"),
        ("  tcp.port == 443  ", "tcp.port == 443"),
        ("```\nhttp && tcp.port != 80\n```", "http && tcp.port != 80"),
        ("```wireshark\ndns\n```", "dns"),
        ("`tls.handshake.type == 1`", "tls.handshake.type == 1"),
        ("tcp.analysis.retransmission\n(this filter finds retransmits)", "tcp.analysis.retransmission"),
        ("", ""),
    ],
)
def test_extract_filter(raw, expected):
    assert _extract_filter(raw) == expected


def test_build_provider_openai_needs_no_key_to_construct(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    provider = build_provider("openai", ProviderConfig(model="demo"))
    assert isinstance(provider, OpenAICompatibleProvider)
    assert provider.name == "openai:demo"


class _FakeResponse:
    def __init__(self, payload):
        self._body = json.dumps(payload).encode("utf-8")

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_generate_parses_choice(monkeypatch):
    provider = OpenAICompatibleProvider(ProviderConfig(base_url="http://x/v1", model="m"))
    payload = {"choices": [{"message": {"content": "```\nhttp && tcp.port != 80\n```"}}]}
    monkeypatch.setattr(
        "plainshark.providers.openai_compat.urllib.request.urlopen",
        lambda request, timeout: _FakeResponse(payload),
    )
    assert provider.generate("http not on 80", "wireshark-display-filter") == (
        "http && tcp.port != 80"
    )


def test_generate_raises_on_bad_shape(monkeypatch):
    provider = OpenAICompatibleProvider(ProviderConfig(base_url="http://x/v1", model="m"))
    monkeypatch.setattr(
        "plainshark.providers.openai_compat.urllib.request.urlopen",
        lambda request, timeout: _FakeResponse({"nope": True}),
    )
    with pytest.raises(ProviderCallError):
        provider.generate("anything", "wireshark-display-filter")
