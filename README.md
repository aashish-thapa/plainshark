# plainshark

**An open, local, execution-graded benchmark for turning plain English into network filters — and, later, a small model that does it offline.**

```
"TCP packets that were retransmitted"   ->   tcp.analysis.retransmission
"HTTP traffic that is not on port 80"   ->   http && tcp.port != 80
```

Most "AI for networking" tools grade themselves on vibes. plainshark grades by
**running** the generated filter against a real packet capture and checking it
selected exactly the right packets. The number is honest because the machine
checks it, not a language model.

> In the spirit of the `nl2bash` → `nl2sh` benchmarks, but for the network wire:
> plain English in, an executable packet filter out, graded by execution.

## Why this is different

- **Score packet sets, not filter text.** Two different filters that select the
  same frames are equally correct. Ground truth is *executed*, never hand-labeled.
- **Thin engine, community content.** The engine (scorer, adapters, CLI) is small
  and stable. The value — the tasks — grows by contribution. Adding a task is a
  JSON file; adding a tool is one adapter. You never touch the engine to add value.
- **Local and private.** Grading shells out to `tshark`; nothing leaves your
  machine. The eventual model is meant to run offline on CPU.

## Status

Early scaffold. The engine, scorer, CLI, and example tasks are here. The fixtures
(the `.pcap` files tasks run against) and the fine-tuned model are **not yet**;
see `content/fixtures/README.md`. The benchmark ships before the model — on
purpose, so the headline number is proven before anyone trains anything.

## Quickstart

```bash
pip install -e ".[dev]"
pytest                          # the scorer's logic, no tshark needed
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

## License

Apache-2.0.
