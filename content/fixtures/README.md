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

> The example tasks reference `web-session.pcap` and `tcp-retransmits.pcap`,
> which are **not yet committed**. Generate or add them, then run
> `plainshark score --provider naive` to see the pipeline grade end to end.
