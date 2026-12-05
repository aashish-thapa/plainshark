# Fixtures

Each task runs its filters against a capture file in this directory. The frames a
task's reference filter selects on its fixture **are** that task's ground truth —
so a fixture and its tasks are a matched pair.

## Adding a fixture

1. Drop a small, license-clean `.pcap` / `.pcapng` here (keep it minimal — just
   enough packets to make the task's answer unambiguous).
2. Record where it came from and its license in `SOURCES.md` (below). Only add
   captures you are allowed to redistribute.
3. Make sure every task's `reference_filters` select a **non-trivial** set on the
   fixture: not zero frames, not every frame. The scorer rejects trivial ground
   truth, because a match-all / match-none filter would game it.

## Sourcing (license-clean)

Good starting points — check the per-file terms before redistributing:

- Wireshark SampleCaptures wiki
- Netresec's public PCAP collection
- Captures you generate yourself (preferred: you control the content and license)

## Committed fixtures

**Synthetic** (regenerate with `python scripts/make_example_fixtures.py`):
`web-session.pcap`, `tcp-retransmits.pcap`, `mixed-traffic.pcap`,
`tcp-anomalies.pcap`.

**Real** (`real/`) — the independent test set, from
[corelight/community-id-spec](https://github.com/corelight/community-id-spec)
(`pcaps/`), BSD-3-Clause:
`tcp.pcap` (TCP/HTTP, captured with a 96-byte snaplen — headers only, no
payload), `udp.pcap` (DNS), `ipv6.pcap` (SMTP over IPv6),
`icmp6.pcap` (ICMPv6), `sctp.pcap`, `rsvp.pcap`.

- `ind-*` tasks grade against these real captures using fields the training set
  didn't originally cover — a generalization test. One exception: `ind-http-uri`
  needs an HTTP request URI, which `tcp.pcap`'s snaplen truncation strips out, so
  it grades against the synthetic `web-session.pcap` instead.
- `held-*` tasks grade against `sctp.pcap`. **SCTP and RSVP are excluded from all
  training** (`build_real_dataset.py`), so these measure true generalization to a
  protocol the model has seen nothing of — a permanent frontier.
