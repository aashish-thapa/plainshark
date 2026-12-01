from __future__ import annotations

from plainshark.display import Packet, _truncate, format_packets


def test_truncate():
    assert _truncate("short", 10) == "short"
    assert _truncate("a very long string", 8) == "a very …"


def _packet(num, src, info):
    return Packet(number=num, time="0.5", src=src, dst="10.0.0.2", proto="TCP", info=info)


def test_format_packets_has_header_and_rows():
    packets = [_packet("1", "10.0.0.1", "SYN"), _packet("2", "10.0.0.9", "ACK")]
    out = format_packets(packets)
    lines = out.splitlines()
    assert lines[0].split()[:2] == ["#", "Time"]      # header
    assert set(lines[1]) <= {"-", " "}                 # separator rule
    assert "SYN" in out and "ACK" in out
    assert len(lines) == 4                             # header + rule + 2 rows


def test_format_truncates_long_fields():
    long_addr = "2001:db8:" + "dead:" * 8 + "beef"
    out = format_packets([_packet("1", long_addr, "x")], max_addr=12)
    assert "…" in out
    assert long_addr not in out


def test_time_is_formatted():
    out = format_packets([Packet("1", "0.4370715", "a", "b", "TCP", "i")])
    assert "0.437" in out


def test_validate_filter_empty_is_skipped():
    from plainshark.display import validate_filter
    assert validate_filter("") is None
