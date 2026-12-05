<div align="center">

# 🦈 plainshark

**Turn plain English into Wireshark / tshark filters — with a small model that runs offline on your own machine.**

[![PyPI](https://img.shields.io/pypi/v/plainshark.svg)](https://pypi.org/project/plainshark/)
[![Python](https://img.shields.io/pypi/pyversions/plainshark.svg)](https://pypi.org/project/plainshark/)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![CI](https://github.com/aashish-thapa/plainshark/actions/workflows/ci.yml/badge.svg)](https://github.com/aashish-thapa/plainshark/actions/workflows/ci.yml)
[![Model](https://img.shields.io/badge/🤗-plainshark--ft-yellow)](https://huggingface.co/iamaashishthapa/plainshark-ft)

</div>

<div align="center">

![plainshark demo: watch live traffic by description, then ask for a filter and grep a pcap](docs/demo.gif)

*`watch` streams live matches off the wire — no filter to copy-paste into a GUI. `ask` hands you the filter; `grep` pulls the packets out of a capture.*

</div>

You describe what you want; plainshark finds the packets. No memorizing Wireshark's
thousands of field names. The model is **~940 MB, runs on CPU, and nothing leaves
your machine** — no API keys, no cloud.

---

## The problem

Wireshark's display-filter language is enormous. On a current build, `tshark -G
fields` lists **over 270,000 fields across more than 3,200 protocols** — and the
spelling is per-protocol, so knowing the protocol doesn't tell you the field. A
TCP reset is `tcp.flags.reset`, a retransmission is `tcp.analysis.retransmission`,
a DNS query name is `dns.qry.name`, a TLS handshake type is `tls.handshake.type`.
There is no pattern to fall back on.

So the real workflow is: stop mid-capture, search the reference, guess a field,
watch it match zero packets, guess again. That knowledge is lookup-shaped, not
memory-shaped — exactly the kind of thing a small model can hold for you.

plainshark does the lookup. You describe the packets in plain English; it writes
the filter. Offline, on your own machine.

## Features

- 🗣️ **Plain English → display filter.** `ask` gives you the filter; `grep` applies it to a `.pcap`; `watch` streams live traffic.
- 🔌 **Fully offline.** A fine-tuned 1.5B model served locally via llama.cpp. Private by default.
- 📊 **Honestly measured.** Every claim is backed by an *execution-graded* benchmark — the generated filter is run and checked against real packets, not judged by another model.
- 🧩 **Pluggable & hackable.** Adding a benchmark task is one JSON file; adding a target tool is one adapter.

## Install

```bash
# PyPI (any platform)
pipx install plainshark

# Arch Linux (AUR)
yay -S python-plainshark        # or: paru -S python-plainshark

# Nix / NixOS — bundles tshark + llama.cpp, wires up live capture
nix run github:aashish-thapa/plainshark -- ask "DNS traffic"
nix profile install github:aashish-thapa/plainshark
```

Then grab the model (~940 MB) and start it:

```bash
plainshark setup --repo iamaashishthapa/plainshark-ft   # downloads the GGUF
plainshark serve                                        # local model, CPU, offline
```

The download is atomic — an interrupted `setup` never leaves a half-written model
that `serve` would fail on. Pass `--sha256 <hex>` to verify the GGUF before it is
installed.

## Usage

```bash
plainshark ask  "HTTP POST requests"                 # -> http.request.method == "POST"
plainshark grep ~/dump.pcap "traffic to 8.8.8.8"     # -> matching packets, as a table
plainshark watch "TLS client hello"                  # -> live capture (needs capture perms)
plainshark ask -q "all DNS traffic" | pbcopy         # -q prints just the filter
```

**Refine without restarting.** Each command remembers the last filter, so you can
narrow, widen, or exclude by describing just the change:

```bash
plainshark ask "DNS traffic"                 # -> dns
plainshark ask --not "port 443"              # -> (dns) and not (tcp.port == 443)
plainshark ask --and "traffic from 10.0.0.5" # -> ((dns) and not (...)) and (ip.src == 10.0.0.5)
```

The model only ever writes one atomic filter; `--and`/`--or`/`--not` compose the
boolean, so compound logic is reliable even where the model alone is weak.

- **No separate server step.** `ask`/`grep`/`watch` start a local model on demand
  if one isn't already running (first call loads it, the rest are instant). Manage
  it with `plainshark serve --status` / `--stop`, or opt out with `--no-autoserve`.
- `ask` caches each answer on disk, so asking the same thing twice is instant and
  offline; pass `--no-cache` to force a fresh model call. `plainshark --version`
  prints the installed version.
- `grep`/`watch` need `tshark`; the Nix install bundles it, or install Wireshark CLI.
- `watch` needs capture permissions. On NixOS: `programs.wireshark.enable = true;` and add your user to the `wireshark` group.
- `ask`/`grep`/`watch` speak the OpenAI API (`--base-url`), so you can also point them at Ollama or a cloud model.

## How good is it?

plainshark grades by **running** the generated filter against real captures and
checking it selected exactly the right packets — no LLM-as-judge. On a 46-task
benchmark (31 synthetic · 11 independent on real pcaps · 4 held-out SCTP), scored
with greedy decoding on CPU so the numbers are reproducible:

| model | common fields | unseen fields (real pcaps) | held-out SCTP | overall |
|---|:---:|:---:|:---:|:---:|
| naive keyword baseline | 29% | 0% | 0/4 | 20% |
| Qwen2.5-Coder-1.5B (untuned, Q4) | 42% | 9% | 0/4 | 30% |
| **plainshark-ft (offline Q4)** | **90%** | **73%** | **0/4** | **78%** |

> **Honest limitations.** Strong on common and unseen single-field filters; weaker
> on compound boolean logic (asked for a SYN-ACK it may append a contradictory
> `&& tcp.flags.syn == 0`) and on protocols it trained on *nothing* for (the
> held-out SCTP frontier is `0/4`). It generalizes *patterns*, not *magic numbers*
> — which is exactly why the project is **benchmark + a continuously-growing
> dataset**, and why the four compound tasks are in the set as the next training
> target. Full method and the generalization story: [`training/README.md`](training/README.md).

## How fast is it?

It runs on your CPU — no GPU. Once the model is loaded, a short query comes back
in well under a second:

| | |
|---|---|
| typical query, model resident | **~0.5 s** (0.4–0.9 s) |
| repeat of a cached query | **instant** — no model call |
| first query after a cold start | a few seconds, paid **once** — the server stays resident |

Measured CPU-only (`llama-server -ngl 0`) on the 1.5B Q4 model (~940 MB), a
24-core laptop-class CPU. The fine-tune is deliberately small: small enough to
page in fast and answer in real time on a laptop, not a workstation. This is why
`serve` keeps the model resident and `ask` caches — you pay the load once.

## Why it's built this way

Most "AI for networking" tools grade themselves on vibes. plainshark is a
**benchmark first, model second**:

- **Score packet *sets*, not filter *text*.** Two filters that select the same
  frames are equally correct; ground truth is executed, never hand-labeled.
- **The miss is the feature.** When the model gets a real query wrong, that query
  becomes a benchmark task and a training example — retrain in ~20 s, and the fix
  is *measurable*. That loop is the whole roadmap.

## Contributing a task

You can improve the benchmark without reading the engine — add a JSON file:

```json
{
  "id": "l4-tcp-resets",
  "prompt": "TCP connections that were reset",
  "tool": "wireshark-display-filter",
  "fixture": "fixtures/real/tcp.pcap",
  "reference_filters": ["tcp.flags.reset == 1"],
  "stratum": "L4"
}
```

CI runs `plainshark check`, which verifies your reference filter compiles and
selects a non-trivial packet set.

## Development

```bash
pip install -e ".[dev]"             # in a venv if your system Python is managed
pytest                              # engine logic, no tshark needed
plainshark score --provider naive   # grade a baseline (needs tshark + fixtures)
```

Architecture: a small, stable engine (`scoring` · `adapters` · `providers` ·
`display` · `cli`) plus a community-owned content layer (`content/tasks` +
`content/fixtures`). A new target tool is a new adapter; a new candidate model is
a new provider; neither touches the scorer.

## Acknowledgements

Built on [Qwen2.5-Coder](https://huggingface.co/Qwen/Qwen2.5-Coder-1.5B-Instruct),
served with [llama.cpp](https://github.com/ggml-org/llama.cpp). Benchmark fixtures
include BSD-licensed captures from
[corelight/community-id-spec](https://github.com/corelight/community-id-spec). In
the lineage of the `nl2bash` → `nl2sh` benchmarks, for the network wire.

## License

[Apache-2.0](LICENSE).
