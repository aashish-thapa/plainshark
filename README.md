# plainshark

**Turn plain English into Wireshark / tshark filters, with a small model that runs
offline on your own machine — plus the execution-graded benchmark that proves it.**

```
$ plainshark ask "TCP packets that were retransmitted"
TCP packets that were retransmitted  ->  tcp.analysis.retransmission

$ plainshark grep capture.pcap "the SMTP traffic"
#   Time    Source                  Destination             Proto  Info
4   0.437   2607:f8b0:400c:c03::1a  2001:470:e5bf:dead:49…  SMTP   S: 220 mx.google.com ESMTP …
3 packet(s)
```

You describe what you want; it finds the packets. No memorizing Wireshark's
thousands of field names. The model is ~940 MB, runs on **CPU**, and nothing
leaves your machine.

## Install & use

```bash
pip install -e .          # or: pipx install .
plainshark serve &        # start the local model (needs llama.cpp on PATH)
plainshark ask  "failed TLS handshakes"
plainshark grep capture.pcap "DNS responses"
```

On NixOS, `./scripts/serve.sh` launches llama.cpp via nix. `ask`/`grep` talk to any
OpenAI-compatible endpoint (`--base-url`), so you can also point them at Ollama or
a cloud API.

## How good is it? (measured, not claimed)

plainshark grades by **running** the generated filter against real captures and
checking it selected exactly the right packets — no LLM-as-judge. On a 42-task
benchmark (26 synthetic + 12 independent on real pcaps + 4 held-out):

| | common fields | real-pcap, unseen fields | held-out protocol |
|---|---|---|---|
| naive keyword | 31% | 0% | — |
| Qwen-1.5B untuned | 50% | 17% | — |
| **fine-tuned (offline Q4)** | **92%** | **~92–100%** | **0/4** |

**Honest:** strong on common filters; weaker on compound boolean logic and on
protocols it was trained on *nothing* for (the held-out SCTP frontier is 0/4). It
learns patterns, not magic numbers — which is why the project is benchmark + a
continuously-growing dataset. Full method and the generalization story:
`training/README.md`.

## Why the benchmark is different

- **Score packet sets, not filter text.** Two filters that select the same frames
  are equally correct. Ground truth is *executed*, never hand-labeled.
- **Thin engine, community content.** Adding a task is a JSON file; adding a tool
  is one adapter. You never touch the engine to add value.
- **Local and private.** Everything — training, grading, serving — runs on your
  machine. No cloud, no API keys required.

## Installing

- **Nix / NixOS (recommended — bundles `tshark` + `llama.cpp`):**
  ```bash
  nix run github:aashish-thapa/plainshark -- ask "DNS traffic"
  nix profile install github:aashish-thapa/plainshark   # then: plainshark ...
  ```
- **pipx (isolated, works where pip is externally managed):** `pipx install plainshark`
- **Model:** `plainshark setup --repo iamaashishthapa/plainshark-ft` downloads the GGUF
  to `~/.cache/plainshark/`, which `plainshark serve` then uses.

## Benchmark / development

```bash
pip install -e ".[dev]"             # in a venv if your system Python is managed
pytest                              # the scorer's logic, no tshark needed
plainshark validate                 # load and check the task set
plainshark score --provider naive   # grade a baseline (needs tshark + fixtures)
```

`naive` is a deliberately dumb keyword baseline. Its job is to **fail** — if it
scores well, the task set is too easy and needs harder cases.

## How a task works

```json
{
  "id": "l4-tcp-retransmissions",
  "prompt": "TCP packets that were retransmitted",
  "tool": "wireshark-display-filter",
  "fixture": "fixtures/tcp-retransmits.pcap",
  "reference_filters": ["tcp.analysis.retransmission"],
  "stratum": "L4"
}
```

The reference filter is the label: run it against the fixture and the frames it
selects are the correct answer. A candidate passes if it selects the same set.
Tasks are stratified L1 (single field) through L5 (stateful) so results show
*where* a model breaks, not just an average.

## Architecture

```
engine (yours, stable)              content (community, grows)
  scoring.py   set comparison         tasks/     one JSON per task
  task.py      load + validate        fixtures/  the captures tasks run against
  adapters/    one per tool  <------- referenced by task.tool
  providers/   one per candidate source (naive | model | api | base)
  runner.py    orchestrates tasks x providers
  cli.py       validate | score
```

- A new target tool (tcpdump/BPF, `dig`, nftables) = a new **adapter**.
- A new candidate (your fine-tune, GPT-4, the base model) = a new **provider**.
- Neither touches the scorer.

## Contributing

The point of the project is that you can contribute a test case without reading
the engine. Add a `content/tasks/*.json` with a prompt, a correct reference
filter, and a fixture; CI grades that the reference actually compiles and selects
a non-trivial set. (Contribution flow and CI: coming with the first fixtures.)

## Publishing (maintainers)

Everything is in place; shipping to the world is three uploads:

```bash
# 1. the model -> HuggingFace (so `plainshark setup` can fetch it)
huggingface-cli upload iamaashishthapa/plainshark-ft training/out/plainshark-ft-q4.gguf

# 2. the package -> PyPI (so `pipx install plainshark` works)
pip install -e ".[publish]"
python -m build && twine upload dist/*

# 3. the repo -> GitHub (CI runs on push; enables `nix run github:...`)
gh repo create plainshark --public --source . --push
```

## License

Apache-2.0.
