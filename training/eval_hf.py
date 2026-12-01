"""Grade the merged fine-tuned model directly with transformers (no GGUF).

Bypasses Ollama's GGUF converter entirely and runs the exact trained weights, so
the score reflects the fine-tune, not a conversion artifact. Uses plainshark's
own scorer + adapter, so the number is comparable to `plainshark score`.

    nix shell nixpkgs#wireshark-cli --command bash -c \
      '. .venv-train/bin/activate && training/run.sh python training/eval_hf.py'
"""
from __future__ import annotations

from pathlib import Path

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer

from plainshark.adapters import build_adapter
from plainshark.providers.openai_compat import _extract_filter, system_prompt
from plainshark.scoring import score_against_references
from plainshark.task import load_tasks

MODEL_DIR = "training/out/merged"
TOOL = "wireshark-display-filter"
CONTENT = Path("content")


def main():
    tok = AutoTokenizer.from_pretrained(MODEL_DIR)
    model = AutoModelForCausalLM.from_pretrained(MODEL_DIR, dtype=torch.bfloat16).to("cuda").eval()

    def generate(prompt: str) -> str:
        messages = [
            {"role": "system", "content": system_prompt(TOOL)},
            {"role": "user", "content": prompt},
        ]
        enc = tok.apply_chat_template(
            messages, add_generation_prompt=True, return_tensors="pt", return_dict=True
        ).to("cuda")
        with torch.no_grad():
            out = model.generate(
                **enc, max_new_tokens=64, do_sample=False, pad_token_id=tok.eos_token_id
            )
        text = tok.decode(out[0][enc["input_ids"].shape[1]:], skip_special_tokens=True)
        return _extract_filter(text)

    adapter = build_adapter(TOOL)
    tasks = load_tasks(CONTENT / "tasks")

    exact = valid = 0
    by_stratum: dict[str, list[int]] = {}
    for task in tasks:
        candidate = generate(task.prompt)
        fixture = str(CONTENT / task.fixture)
        refs = [adapter.select(r, fixture) for r in task.reference_filters]
        refs = [r for r in refs if r]
        score = score_against_references(adapter.select(candidate, fixture), refs)
        exact += score.exact
        valid += score.valid
        by_stratum.setdefault(task.stratum, [0, 0])
        by_stratum[task.stratum][0] += score.exact
        by_stratum[task.stratum][1] += 1
        mark = "PASS" if score.exact else "fail"
        print(f"{mark:4} {task.stratum:3} {task.id:24} {candidate}")

    n = len(tasks)
    print(f"\nexact-match: {exact}/{n} ({exact / n:.1%})   validity: {valid}/{n} ({valid / n:.1%})")
    for stratum in sorted(by_stratum):
        got, total = by_stratum[stratum]
        print(f"  {stratum}: {got}/{total} ({got / total:.1%})")


if __name__ == "__main__":
    main()
