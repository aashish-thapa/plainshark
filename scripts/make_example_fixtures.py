"""Generate the example fixtures the shipped tasks grade against.

Reproducible on purpose: a reviewer (or CI) can regenerate the pcaps and confirm
the reference filters still select the expected non-trivial frame sets. Requires
scapy (dev-only; not an engine dependency).

    python scripts/make_example_fixtures.py

Writes:
    content/fixtures/web-session.pcap     HTTP on port 80 and port 8080
    content/fixtures/tcp-retransmits.pcap a TCP stream with one retransmission
"""
from __future__ import annotations

from pathlib import Path

from scapy.all import IP, TCP, Ether, Raw, wrpcap

FIXTURES = Path(__file__).resolve().parents[1] / "content" / "fixtures"

CLIENT = "10.0.0.10"
SERVER = "93.184.216.34"


def _seg(sport, dport, flags, seq, ack, payload=b""):
    pkt = Ether() / IP(src=CLIENT, dst=SERVER) / TCP(
        sport=sport, dport=dport, flags=flags, seq=seq, ack=ack
    )
    if payload:
        pkt = pkt / Raw(load=payload)
    return pkt


def _seg_rev(sport, dport, flags, seq, ack, payload=b""):
    pkt = Ether() / IP(src=SERVER, dst=CLIENT) / TCP(
        sport=sport, dport=dport, flags=flags, seq=seq, ack=ack
    )
    if payload:
        pkt = pkt / Raw(load=payload)
    return pkt


def web_session():
    """HTTP request/response on port 80 and again via a proxy on port 8080.

    Expected: `http` selects all 4 message frames; `http && tcp.port != 80`
    selects only the 2 on 8080.
    """
    get = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"
    pkts = []

    # Direct HTTP on port 80 (ephemeral client port 50000)
    pkts += [
        _seg(50000, 80, "S", 100, 0),
        _seg_rev(80, 50000, "SA", 500, 101),
        _seg(50000, 80, "A", 101, 501),
        _seg(50000, 80, "PA", 101, 501, get),
        _seg_rev(80, 50000, "PA", 501, 101 + len(get), ok),
    ]
    # Proxied HTTP on port 8080 (ephemeral client port 50001)
    pkts += [
        _seg(50001, 8080, "PA", 200, 900, get),
        _seg_rev(8080, 50001, "PA", 900, 200 + len(get), ok),
    ]
    return pkts


def tcp_retransmits():
    """A TCP stream where the final data segment repeats an already-seen seq.

    Expected: `tcp.analysis.retransmission` selects exactly that one frame.
    """
    data_a = b"A" * 10
    data_b = b"B" * 10
    return [
        _seg(60000, 443, "S", 0, 0),
        _seg_rev(443, 60000, "SA", 0, 1),
        _seg(60000, 443, "A", 1, 1),
        _seg(60000, 443, "PA", 1, 1, data_a),       # seq 1..10
        _seg_rev(443, 60000, "A", 1, 11),
        _seg(60000, 443, "PA", 11, 1, data_b),      # seq 11..20 (advances nextseq)
        _seg(60000, 443, "PA", 1, 1, data_a),       # repeats seq 1 -> retransmission
    ]


def main():
    FIXTURES.mkdir(parents=True, exist_ok=True)
    wrpcap(str(FIXTURES / "web-session.pcap"), web_session())
    wrpcap(str(FIXTURES / "tcp-retransmits.pcap"), tcp_retransmits())
    print(f"wrote fixtures to {FIXTURES}")


if __name__ == "__main__":
    main()
