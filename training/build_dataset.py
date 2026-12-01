"""Build a synthetic NL -> Wireshark-display-filter training set.

The base model already knows the *vibe*; what it lacks is Wireshark's exact field
vocabulary (it reaches for BPF `port`, invents `tcp.retransmit`). So this set is
deliberately vocabulary-dense: many correct (natural-language -> exact field)
pairs across protocols, ports, flags, and comparisons, plus boolean compositions.

Output is JSONL chat records using the SAME system prompt the model is served
with (imported from the provider), so training and inference never drift.

    python training/build_dataset.py --out training/data/train.jsonl

Discipline: this is TRAINING data. The hand-authored tasks in content/tasks/ are
the HELD-OUT eval set and must not be mixed in — keeping them separate is the
only honest way to read the fine-tune's score.
"""
from __future__ import annotations

import argparse
import json
from itertools import combinations
from pathlib import Path
from typing import Iterator, List, Tuple

from plainshark.providers.openai_compat import system_prompt

TOOL = "wireshark-display-filter"
Pair = Tuple[str, str]  # (natural language, filter)

PROTOCOLS: List[Pair] = []
for _filter, _phrasings in [
    ("dns", ["DNS traffic", "all DNS packets", "show DNS", "DNS messages"]),
    ("http", ["HTTP traffic", "all HTTP packets", "web traffic over HTTP"]),
    ("tls", ["TLS traffic", "encrypted TLS packets", "SSL or TLS traffic"]),
    ("tcp", ["TCP traffic", "all TCP packets", "TCP segments"]),
    ("udp", ["UDP traffic", "all UDP packets", "UDP datagrams"]),
    ("icmp", ["ICMP traffic", "all ICMP packets", "ping traffic"]),
    ("arp", ["ARP traffic", "ARP packets", "address resolution traffic"]),
    ("dhcp", ["DHCP traffic", "DHCP packets"]),
    ("quic", ["QUIC traffic", "QUIC packets"]),
]:
    PROTOCOLS += [(nl, _filter) for nl in _phrasings]

PORTS = {80: "80", 443: "443", 22: "22 (SSH)", 53: "53", 25: "25 (SMTP)", 3389: "3389 (RDP)"}

FLAGS: List[Pair] = []
for _filter, _phrasings in [
    ("tcp.flags.syn == 1", ["TCP SYN packets", "SYN packets"]),
    ("tcp.flags.reset == 1", ["TCP resets", "RST packets", "connections that were reset"]),
    ("tcp.flags.fin == 1", ["TCP FIN packets", "connection close packets"]),
    ("tcp.flags.syn == 1 && tcp.flags.ack == 0", ["SYN packets with no ACK", "new connection attempts"]),
    ("tcp.analysis.retransmission", ["retransmitted segments", "TCP retransmissions", "retransmits"]),
]:
    FLAGS += [(nl, _filter) for nl in _phrasings]

SIMPLE_FOR_COMBO = [("dns", "DNS"), ("http", "HTTP"), ("tls", "TLS"), ("icmp", "ICMP"),
                    ("arp", "ARP"), ("udp", "UDP")]


def protocol_pairs() -> Iterator[Pair]:
    yield from PROTOCOLS


def port_pairs() -> Iterator[Pair]:
    for num, label in PORTS.items():
        yield (f"traffic on port {num}", f"tcp.port == {num}")
        yield (f"packets to or from port {num}", f"tcp.port == {num}")


def flag_pairs() -> Iterator[Pair]:
    yield from FLAGS


def http_pairs() -> Iterator[Pair]:
    for method in ["GET", "POST", "PUT", "DELETE", "HEAD"]:
        yield (f"HTTP {method} requests", f'http.request.method == "{method}"')
    for code in [200, 301, 404, 500, 403]:
        yield (f"HTTP responses with status {code}", f"http.response.code == {code}")
    yield ("HTTP requests", "http.request")
    yield ("HTTP responses", "http.response")


def dns_pairs() -> Iterator[Pair]:
    yield ("DNS queries", "dns.flags.response == 0")
    yield ("DNS requests only", "dns.flags.response == 0")
    yield ("DNS responses", "dns.flags.response == 1")
    yield ("DNS replies", "dns.flags.response == 1")
    for host in ["example.com", "google.com", "github.com"]:
        yield (f"DNS queries for {host}", f'dns.qry.name == "{host}"')


def tls_pairs() -> Iterator[Pair]:
    yield ("TLS client hello messages", "tls.handshake.type == 1")
    yield ("TLS server hello messages", "tls.handshake.type == 2")
    yield ("TLS handshakes", "tls.handshake")
    yield ("TLS alerts", "tls.alert_message")


def ip_pairs() -> Iterator[Pair]:
    for host in ["10.0.0.1", "192.168.1.1", "8.8.8.8", "1.1.1.1"]:
        yield (f"traffic to or from {host}", f"ip.addr == {host}")
        yield (f"packets coming from {host}", f"ip.src == {host}")
        yield (f"packets going to {host}", f"ip.dst == {host}")


def compare_pairs() -> Iterator[Pair]:
    for n in [100, 500, 1000, 1500]:
        yield (f"packets larger than {n} bytes", f"frame.len > {n}")
        yield (f"packets smaller than {n} bytes", f"frame.len < {n}")
    for ttl in [5, 10, 64]:
        yield (f"packets with a TTL below {ttl}", f"ip.ttl < {ttl}")


def icmp_pairs() -> Iterator[Pair]:
    yield ("ICMP echo requests", "icmp.type == 8")
    yield ("ping requests being sent", "icmp.type == 8")
    yield ("ICMP echo replies", "icmp.type == 0")
    yield ("ICMP destination unreachable", "icmp.type == 3")


def combination_pairs() -> Iterator[Pair]:
    for (fa, la), (fb, lb) in combinations(SIMPLE_FOR_COMBO, 2):
        yield (f"{la} or {lb} traffic", f"{fa} || {fb}")
        yield (f"{la} and not {lb}", f"{fa} && !{fb}")


GENERATORS = [
    protocol_pairs, port_pairs, flag_pairs, http_pairs, dns_pairs,
    tls_pairs, ip_pairs, compare_pairs, icmp_pairs, combination_pairs,
]


def all_pairs() -> List[Pair]:
    seen = set()
    pairs = []
    for gen in GENERATORS:
        for nl, filt in gen():
            key = (nl.lower(), filt)
            if key not in seen:
                seen.add(key)
                pairs.append((nl, filt))
    return pairs


def to_record(nl: str, filt: str) -> dict:
    return {
        "messages": [
            {"role": "system", "content": system_prompt(TOOL)},
            {"role": "user", "content": nl},
            {"role": "assistant", "content": filt},
        ]
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="training/data/train.jsonl")
    args = parser.parse_args()

    pairs = all_pairs()
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        for nl, filt in pairs:
            fh.write(json.dumps(to_record(nl, filt)) + "\n")

    print(f"wrote {len(pairs)} training pairs to {out}")
    for nl, filt in pairs[:6]:
        print(f"  {nl!r} -> {filt}")


if __name__ == "__main__":
    main()
