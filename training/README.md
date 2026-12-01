# Training

The plan for the small local model that turns plain English into Wireshark
display filters, offline. Benchmark first, model second — so the number is
trustworthy before anything is trained.

## What we learned from the base model

Untuned **Qwen2.5-Coder-1.5B** scores the same as a dumb keyword baseline on the
benchmark (~31%): it knows the *shape* of a filter but not Wireshark's exact
field vocabulary — it reaches for BPF's bare `port`, invents `tcp.retransmit`,
and only ~a third of its outputs are even valid filters. That is a
vocabulary gap, and a vocabulary gap is what fine-tuning fixes.

## The data

`build_dataset.py` emits a synthetic, **vocabulary-dense** training set: many
correct `(natural language -> exact field expression)` pairs across protocols,
ports, TCP flags, HTTP methods/status, DNS/TLS fields, comparisons, and boolean
compositions. Every generated filter is validated to compile in tshark.

```bash
python training/build_dataset.py --out training/data/train.jsonl
```

Records are chat JSONL using the **same system prompt the model is served with**
(imported from `plainshark.providers.openai_compat.system_prompt`), so training
and inference never drift.

### Held-out discipline (non-negotiable)

- `training/data/` is **training** data (synthetic, templated).
- `content/tasks/` is the **held-out eval** (hand-authored prompts), and is
  *never* mixed into training. Grading the fine-tune on tasks it was trained on
  would be cheating the only number that matters.
- This synthetic seed is a starting point; the next lever on quality is more and
  more-varied pairs (real cheatsheets, paraphrases, harder compositions).

## The fine-tune (local GPU — verified on an RTX 5070 Ti, 12 GB)

bf16 LoRA, not QLoRA: a 1.5B fits in 12 GB. Versions pinned and verified on this
machine: `torch 2.11.0+cu128`, `transformers 5.25.0`, `peft 0.22.0`,
`accelerate 1.16.0`, `datasets 5.2.0`. On NixOS the `training/run.sh` wrapper
supplies what pip-torch needs (libstdc++, libcuda, `TRITON_LIBCUDA_PATH`, and
`Python.h` on `CPATH` for Triton's runtime compile).

```bash
training/run.sh python training/train.py     # LoRA + merge -> training/out/merged
```

Recipe: `Qwen/Qwen2.5-Coder-1.5B-Instruct`, LoRA r=32 / alpha=64 / dropout=0.05,
all linear layers, LR 2e-4 cosine, 3 epochs, bf16. ~18 s on the GPU for the seed set.

## Results

Benchmark = 38 tasks: 26 synthetic (fields overlap training) + 12 independent on
real pcaps (`content/fixtures/real/`) using fields the training set did not cover.

| model | synthetic 26 | independent 12 |
|---|---|---|
| naive keyword | 31% | 0% |
| Qwen-1.5B untuned | 50% | 17% |
| Qwen-1.5B fine-tuned (130 pairs) | 92% | 33% |
| **Qwen-1.5B fine-tuned (192 pairs, broadened)** | **92%** | **92%** |

**The generalization loop.** The v1 fine-tune reverted to its trained vocabulary
on unseen fields (`icmp` for ICMPv6, `ip.addr` for `ipv6.addr`) → 33%. Broadening
the training set to cover those field *families* — with different values and
phrasings than the eval — lifted the independent score to 92%, no regression on
the 26. Lesson: **coverage in → accuracy out.**

**Honest frontier:** the broadened fields are now in-distribution (the model saw
novel *values*, same field *names*). A truly held-out probe needs field families
trained on nothing (e.g. `sctp`, `rsvp` — pcaps available) — the next rigor step.

## Measuring

Direct, on the real merged weights (no conversion — the faithful measurement):

```bash
nix shell nixpkgs#wireshark-cli --command bash -c \
  '. .venv-train/bin/activate && training/run.sh python training/eval_hf.py'
```

Via Ollama (the product serving path):

```bash
ollama create plainshark-ft -f training/Modelfile --quantize q4_K_M
plainshark score --provider openai --model plainshark-ft \
  --base-url http://localhost:11434/v1 --api-key-env NONE
```

> Known issue: Ollama's current GGUF runner crashes on this model
> (`llama_sampler_dist_apply` assertion). Serving fix pending; use the direct
> `eval_hf.py` path for now.
