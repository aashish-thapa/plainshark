from __future__ import annotations

import pytest

from plainshark import compose


def test_and_wraps_both_atoms():
    assert compose.combine("dns", "ip.addr == 8.8.8.8", "and") == "(dns) and (ip.addr == 8.8.8.8)"


def test_or_wraps_both_atoms():
    assert compose.combine("tcp", "udp", "or") == "(tcp) or (udp)"


def test_and_not_excludes():
    assert compose.combine("http", "tcp.port == 443", "and not") == "(http) and not (tcp.port == 443)"


def test_empty_base_degrades_to_the_addition():
    assert compose.combine("", "dns", "and") == "dns"
    assert compose.combine("", "dns", "or") == "dns"


def test_empty_base_with_and_not_negates_the_addition():
    assert compose.combine("", "arp", "and not") == "not (arp)"


def test_empty_addition_returns_base_unchanged():
    assert compose.combine("dns", "", "and") == "dns"


def test_unknown_op_raises():
    with pytest.raises(ValueError):
        compose.combine("tcp", "udp", "xor")


def test_parenthesizing_prevents_precedence_bugs():
    # `a or b and c` would bind differently; wrapping keeps the user's intent
    assert compose.combine("tcp or udp", "icmp", "and") == "(tcp or udp) and (icmp)"
