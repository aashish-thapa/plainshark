"""Generate the fixtures the shipped tasks grade against.

Reproducible on purpose: a reviewer (or CI) can regenerate the pcaps and confirm
the reference filters still select the expected non-trivial frame sets. Requires
scapy (dev-only; not an engine dependency).

    python scripts/make_example_fixtures.py

Writes, into content/fixtures/:
    web-session.pcap      HTTP on port 80 and port 8080
    tcp-retransmits.pcap  a TCP stream with one retransmission
    mixed-traffic.pcap    DNS, HTTP, TLS, ICMP, ARP, UDP, TCP handshakes
    tcp-anomalies.pcap    refused (RST), retransmission, FIN teardown
"""
from __future__ import annotations

from pathlib import Path

from scapy.all import (
    ARP,
    DNS,
    DNSQR,
    DNSRR,
    ICMP,
    IP,
    TCP,
    UDP,
    Ether,
    Raw,
    wrpcap,
)

FIXTURES = Path(__file__).resolve().parents[1] / "content" / "fixtures"

CLIENT = "10.0.0.10"
WEB = "93.184.216.34"
DNS_SERVER = "10.0.0.1"
OTHER = "1.1.1.1"

GET = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"


def _ip(src, dst):
    return Ether() / IP(src=src, dst=dst)


def _tls_client_hello() -> bytes:
    """Minimal, well-formed TLS 1.2 ClientHello record (tshark reads the type)."""
    random = b"\x00" * 32
    body = b"\x03\x03" + random + b"\x00" + b"\x00\x02\x00\x2f" + b"\x01\x00"
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


def web_session():
    pkts = [
        _ip(CLIENT, WEB) / TCP(sport=50000, dport=80, flags="S", seq=100, ack=0),
        _ip(WEB, CLIENT) / TCP(sport=80, dport=50000, flags="SA", seq=500, ack=101),
        _ip(CLIENT, WEB) / TCP(sport=50000, dport=80, flags="A", seq=101, ack=501),
        _ip(CLIENT, WEB) / TCP(sport=50000, dport=80, flags="PA", seq=101, ack=501) / Raw(GET),
        _ip(WEB, CLIENT) / TCP(sport=80, dport=50000, flags="PA", seq=501, ack=101 + len(GET)) / Raw(OK),
        _ip(CLIENT, WEB) / TCP(sport=50001, dport=8080, flags="PA", seq=200, ack=900) / Raw(GET),
        _ip(WEB, CLIENT) / TCP(sport=8080, dport=50001, flags="PA", seq=900, ack=200 + len(GET)) / Raw(OK),
    ]
    return pkts


def tcp_retransmits():
    a, b = b"A" * 10, b"B" * 10
    return [
        _ip(CLIENT, WEB) / TCP(sport=60000, dport=443, flags="S", seq=0, ack=0),
        _ip(WEB, CLIENT) / TCP(sport=443, dport=60000, flags="SA", seq=0, ack=1),
        _ip(CLIENT, WEB) / TCP(sport=60000, dport=443, flags="A", seq=1, ack=1),
        _ip(CLIENT, WEB) / TCP(sport=60000, dport=443, flags="PA", seq=1, ack=1) / Raw(a),
        _ip(WEB, CLIENT) / TCP(sport=443, dport=60000, flags="A", seq=1, ack=11),
        _ip(CLIENT, WEB) / TCP(sport=60000, dport=443, flags="PA", seq=11, ack=1) / Raw(b),
        _ip(CLIENT, WEB) / TCP(sport=60000, dport=443, flags="PA", seq=1, ack=1) / Raw(a),  # retransmission
    ]


def mixed_traffic():
    ch = _tls_client_hello()
    return [
        # DNS query + response
        _ip(CLIENT, DNS_SERVER) / UDP(sport=40000, dport=53)
        / DNS(id=1, rd=1, qd=DNSQR(qname="example.com")),
        _ip(DNS_SERVER, CLIENT) / UDP(sport=53, dport=40000)
        / DNS(id=1, qr=1, aa=1, qd=DNSQR(qname="example.com"),
              an=DNSRR(rrname="example.com", rdata=WEB)),
        # HTTP over port 80 (with handshake)
        _ip(CLIENT, WEB) / TCP(sport=50100, dport=80, flags="S", seq=0, ack=0),
        _ip(WEB, CLIENT) / TCP(sport=80, dport=50100, flags="SA", seq=0, ack=1),
        _ip(CLIENT, WEB) / TCP(sport=50100, dport=80, flags="A", seq=1, ack=1),
        _ip(CLIENT, WEB) / TCP(sport=50100, dport=80, flags="PA", seq=1, ack=1) / Raw(GET),
        _ip(WEB, CLIENT) / TCP(sport=80, dport=50100, flags="PA", seq=1, ack=1 + len(GET)) / Raw(OK),
        # TLS ClientHello over port 443
        _ip(CLIENT, WEB) / TCP(sport=50200, dport=443, flags="S", seq=0, ack=0),
        _ip(WEB, CLIENT) / TCP(sport=443, dport=50200, flags="SA", seq=0, ack=1),
        _ip(CLIENT, WEB) / TCP(sport=50200, dport=443, flags="A", seq=1, ack=1),
        _ip(CLIENT, WEB) / TCP(sport=50200, dport=443, flags="PA", seq=1, ack=1) / Raw(ch),
        # ICMP echo request + reply
        _ip(CLIENT, OTHER) / ICMP(type=8) / Raw(b"ping"),
        _ip(OTHER, CLIENT) / ICMP(type=0) / Raw(b"ping"),
        # Plain UDP (not DNS)
        _ip(CLIENT, OTHER) / UDP(sport=40001, dport=12345) / Raw(b"hello-udp"),
        # ARP request + reply
        Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, psrc=CLIENT, pdst=DNS_SERVER),
        Ether() / ARP(op=2, psrc=DNS_SERVER, pdst=CLIENT),
    ]


def tcp_anomalies():
    data = b"X" * 10
    return [
        # Refused: SYN -> RST/ACK
        _ip(CLIENT, WEB) / TCP(sport=51000, dport=81, flags="S", seq=0, ack=0),
        _ip(WEB, CLIENT) / TCP(sport=81, dport=51000, flags="RA", seq=0, ack=1),
        # Retransmission stream
        _ip(CLIENT, WEB) / TCP(sport=51001, dport=80, flags="S", seq=0, ack=0),
        _ip(WEB, CLIENT) / TCP(sport=80, dport=51001, flags="SA", seq=0, ack=1),
        _ip(CLIENT, WEB) / TCP(sport=51001, dport=80, flags="A", seq=1, ack=1),
        _ip(CLIENT, WEB) / TCP(sport=51001, dport=80, flags="PA", seq=1, ack=1) / Raw(data),
        _ip(CLIENT, WEB) / TCP(sport=51001, dport=80, flags="PA", seq=1, ack=1) / Raw(data),  # retransmission
        # FIN teardown
        _ip(CLIENT, WEB) / TCP(sport=51001, dport=80, flags="FA", seq=11, ack=1),
        _ip(WEB, CLIENT) / TCP(sport=80, dport=51001, flags="FA", seq=1, ack=12),
        _ip(CLIENT, WEB) / TCP(sport=51001, dport=80, flags="A", seq=12, ack=2),
    ]


def main():
    FIXTURES.mkdir(parents=True, exist_ok=True)
    wrpcap(str(FIXTURES / "web-session.pcap"), web_session())
    wrpcap(str(FIXTURES / "tcp-retransmits.pcap"), tcp_retransmits())
    wrpcap(str(FIXTURES / "mixed-traffic.pcap"), mixed_traffic())
    wrpcap(str(FIXTURES / "tcp-anomalies.pcap"), tcp_anomalies())
    print(f"wrote fixtures to {FIXTURES}")


if __name__ == "__main__":
    main()
