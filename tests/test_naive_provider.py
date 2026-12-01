from __future__ import annotations

from plainshark.providers.naive import NaiveProvider


def test_naive_maps_known_keyword():
    provider = NaiveProvider()
    assert provider.generate("show all HTTP traffic", "wireshark-display-filter") == "http"


def test_naive_abstains_on_unknown():
    provider = NaiveProvider()
    assert provider.generate("packets larger than 1500 bytes", "wireshark-display-filter") == ""


def test_naive_first_keyword_wins():
    provider = NaiveProvider()
    # "dns" appears before "tcp" in the keyword order
    assert provider.generate("dns over tcp", "wireshark-display-filter") == "dns"
