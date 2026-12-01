"""LoRA fine-tune Qwen2.5-Coder-1.5B on the NL->display-filter pairs.

bf16 LoRA (not QLoRA): a 1.5B fits comfortably in 12 GB, so no 4-bit needed.
Trains only on the assistant completion (the prompt tokens are masked).

Run with the NixOS lib wrapper so torch finds libstdc++ / libcuda:

    training/run.sh python training/train.py

Writes a merged model to training/out/merged/, ready for GGUF conversion.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import torch
from datasets import Dataset
from peft import LoraConfig, get_peft_model
from transformers import (
    AutoModelForCausalLM,
    AutoTokenizer,
    DataCollatorForSeq2Seq,
    Trainer,
    TrainingArguments,
)

DEFAULT_MODEL = "Qwen/Qwen2.5-Coder-1.5B-Instruct"
LORA_TARGETS = ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"]


def load_pairs(path: Path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _token_ids(result):
    # transformers 5.x apply_chat_template returns a BatchEncoding; older returns a list.
    return result["input_ids"] if hasattr(result, "keys") else result


def to_example(tokenizer, record, max_len: int, im_end_id: int):
    messages = record["messages"]
    prompt_messages = [m for m in messages if m["role"] != "assistant"]
    answer = next(m["content"] for m in messages if m["role"] == "assistant")

    # Build the token boundary ourselves so joint-vs-separate tokenization at the
    # assistant header can't shift the mask. Train on the answer plus <|im_end|>.
    prompt = _token_ids(
        tokenizer.apply_chat_template(prompt_messages, tokenize=True, add_generation_prompt=True)
    )
    completion = tokenizer.encode(answer, add_special_tokens=False) + [im_end_id]

    input_ids = (prompt + completion)[:max_len]
    labels = ([-100] * len(prompt) + completion)[:max_len]
    return {"input_ids": input_ids, "attention_mask": [1] * len(input_ids), "labels": labels}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="training/data")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--out", default="training/out")
    ap.add_argument("--epochs", type=float, default=3.0)
    ap.add_argument("--batch", type=int, default=4)
    ap.add_argument("--grad-accum", type=int, default=4)
    ap.add_argument("--lr", type=float, default=2e-4)
    ap.add_argument("--max-len", type=int, default=512)
    args = ap.parse_args()

    tokenizer = AutoTokenizer.from_pretrained(args.model)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    im_end_id = tokenizer.convert_tokens_to_ids("<|im_end|>")

    data_path = Path(args.data)
    files = sorted(data_path.glob("*.jsonl")) if data_path.is_dir() else [data_path]
    pairs = [record for f in files for record in load_pairs(f)]
    examples = [to_example(tokenizer, r, args.max_len, im_end_id) for r in pairs]
    print(f"loaded {len(examples)} training examples from {[f.name for f in files]}")
    # sanity: show the first example's trainable completion
    first = examples[0]
    trained = [t for t, l in zip(first["input_ids"], first["labels"]) if l != -100]
    print("example completion:", repr(tokenizer.decode(trained)))

    dataset = Dataset.from_list(examples)

    model = AutoModelForCausalLM.from_pretrained(args.model, dtype=torch.bfloat16)
    model = get_peft_model(
        model,
        LoraConfig(
            r=32, lora_alpha=64, lora_dropout=0.05, bias="none",
            task_type="CAUSAL_LM", target_modules=LORA_TARGETS,
        ),
    )
    model.print_trainable_parameters()

    training_args = TrainingArguments(
        output_dir=f"{args.out}/checkpoints",
        per_device_train_batch_size=args.batch,
        gradient_accumulation_steps=args.grad_accum,
        num_train_epochs=args.epochs,
        learning_rate=args.lr,
        lr_scheduler_type="cosine",
        warmup_steps=5,
        bf16=True,
        logging_steps=5,
        save_strategy="no",
        report_to="none",
    )

    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=dataset,
        data_collator=DataCollatorForSeq2Seq(tokenizer, padding=True, label_pad_token_id=-100),
    )
    trainer.train()

    merged_dir = Path(args.out) / "merged"
    merged = model.merge_and_unload()
    merged.save_pretrained(merged_dir)
    tokenizer.save_pretrained(merged_dir)
    print(f"merged model written to {merged_dir}")


if __name__ == "__main__":
    main()
