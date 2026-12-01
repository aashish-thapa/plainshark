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

## The fine-tune (runs on the local GPU — 12 GB is plenty for a 1.5B QLoRA)

Recipe mirrors the approach that worked for the reference project:

- Base: `Qwen/Qwen2.5-Coder-1.5B-Instruct`
- Method: LoRA (r=32, alpha=64, dropout=0.05), target = all linear layers
- LR 2e-4 cosine, ~2 epochs, seq len 512, bf16
- Merge to base, convert to GGUF, quantize (Q4_K_M) for offline serving

`train.py` is added once the GPU build is up and the exact `transformers` /
`peft` / `trl` versions are pinned and verified on this machine (no guessed APIs).

## Measuring

Serve the fine-tuned GGUF via Ollama/llama.cpp, then grade it through the same
harness as every other provider:

```bash
plainshark score --provider openai \
  --base-url http://localhost:11434/v1 --model plainshark-ft --api-key-env NONE
```

The row that matters: **fine-tuned vs. untuned base vs. naive**, reported with
confidence intervals once the task set is large enough to make them meaningful.
