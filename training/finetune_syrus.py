#!/usr/bin/env python3
"""QLoRA fine-tuning for the SYRUS-NET structured planner.

Trains an adapter on top of Qwen/Qwen3-8B using completion-only loss. The prompt
and completion are tokenized separately with Qwen3 thinking disabled, so the
model learns to emit the plan JSON directly rather than a reasoning block.

Dataset format (JSONL, one object per line):
{
  "id": "optional-example-id",
  "prompt": [
    {"role": "system", "content": "planner instructions and registry"},
    {"role": "user", "content": "natural-language request"}
  ],
  "completion": [
    {"role": "assistant", "content": "{\"clarification\":null,\"steps\":[]}"}
  ]
}

Run from the repository root:
  python training/finetune_syrus.py --dry-run
  python training/finetune_syrus.py --train-file training/data/train.jsonl

Use --dry-run before spending GPU time. It validates the dataset, checks every
completion against the production SYRUS plan schema, tokenizes all examples,
and reports any sequence over --max-length. It does not load the model.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


# --------------------------------------------------------------------------- data
def load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        raise ValueError(f"dataset file not found: {path}")
    records: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, 1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_no}: invalid JSON: {exc}") from exc
            if not isinstance(obj, dict):
                raise ValueError(f"{path}:{line_no}: each record must be a JSON object")
            obj["_line"] = line_no
            records.append(obj)
    if not records:
        raise ValueError(f"{path}: dataset is empty")
    return records


def validate_messages(messages: Any, label: str, line: int) -> list[dict[str, str]]:
    if not isinstance(messages, list) or not messages:
        raise ValueError(f"line {line}: {label} must be a non-empty message list")
    out: list[dict[str, str]] = []
    for message in messages:
        if not isinstance(message, dict):
            raise ValueError(f"line {line}: {label} contains a non-object message")
        role, content = message.get("role"), message.get("content")
        if role not in ("system", "user", "assistant") or not isinstance(content, str):
            raise ValueError(f"line {line}: {label} has an invalid role or content")
        if not content.strip():
            raise ValueError(f"line {line}: {label} has empty content")
        out.append({"role": role, "content": content})
    return out


def validate_record(record: dict[str, Any]) -> dict[str, Any]:
    """Validate against the exact planner contract used by the running system."""
    from syrus.server.planner import PlanPayload

    line = record["_line"]
    prompt = validate_messages(record.get("prompt"), "prompt", line)
    completion = validate_messages(record.get("completion"), "completion", line)
    if len(completion) != 1 or completion[0]["role"] != "assistant":
        raise ValueError(f"line {line}: completion must contain exactly one assistant message")

    raw = completion[0]["content"].strip()
    if raw.startswith("```"):
        raise ValueError(f"line {line}: completion must be raw JSON, not a Markdown code fence")
    try:
        plan = json.loads(raw)
        payload = PlanPayload.model_validate(plan)
    except Exception as exc:
        raise ValueError(f"line {line}: completion is not a valid SYRUS plan: {exc}") from exc
    if payload.clarification and payload.steps:
        raise ValueError(f"line {line}: clarification and steps cannot both be present")
    followup_round = any("UNTRUSTED_TOOL_OUTPUT" in m["content"] for m in prompt if m["role"] == "user")
    if not payload.clarification and not payload.steps and not followup_round:
        # An empty plan means "the request is complete", which only makes sense after results.
        raise ValueError(f"line {line}: plan has neither clarification nor steps")
    if payload.needs_followup and not payload.steps:
        raise ValueError(f"line {line}: needs_followup requires at least one step")
    for step in payload.steps:
        if (step.device is None) == (step.agent is None):
            raise ValueError(f"line {line}: step {step.id} must target exactly one device or agent")
        if step.agent is not None:
            # Agent targets must remain explicit; no silent conversion to a device target.
            if not isinstance(step.agent, str) or not step.agent:
                raise ValueError(f"line {line}: step {step.id} has an invalid agent")

    # Compact output makes the target deterministic and avoids training on formatting noise.
    completion[0]["content"] = json.dumps(plan, ensure_ascii=False, separators=(",", ":"))
    return {"prompt": prompt, "completion": completion, "id": str(record.get("id", f"line-{line}"))}


def load_and_validate(path: Path) -> list[dict[str, Any]]:
    records = load_jsonl(path)
    validated = [validate_record(r) for r in records]
    seen: dict[str, str] = {}
    deduped: list[dict[str, Any]] = []
    for record in validated:
        key = hashlib.sha256(
            json.dumps({"prompt": record["prompt"], "completion": record["completion"]},
                       sort_keys=True).encode()
        ).hexdigest()
        if key in seen:
            print(f"warning: skipping duplicate {record['id']} (same as {seen[key]})", file=sys.stderr)
            continue
        seen[key] = record["id"]
        deduped.append(record)
    return deduped


def split_train_eval(records: list[dict[str, Any]], eval_fraction: float,
                     seed: int) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if eval_fraction <= 0:
        return records, []
    if not 0 < eval_fraction < 0.5:
        raise ValueError("--validation-split must be between 0 and 0.5")
    indices = list(range(len(records)))
    random.Random(seed).shuffle(indices)
    n_eval = max(1, int(round(len(records) * eval_fraction)))
    if len(records) - n_eval < 1:
        raise ValueError("not enough examples for a train/validation split")
    eval_idx = set(indices[:n_eval])
    return ([r for i, r in enumerate(records) if i not in eval_idx],
            [r for i, r in enumerate(records) if i in eval_idx])


def assert_no_prompt_leakage(train: list[dict[str, Any]], eval_set: list[dict[str, Any]]) -> None:
    def prompts(items: Iterable[dict[str, Any]]) -> set[str]:
        return {json.dumps(r["prompt"], sort_keys=True) for r in items}
    overlap = prompts(train) & prompts(eval_set)
    if overlap:
        raise ValueError(f"{len(overlap)} prompt(s) occur in both train and evaluation data")


# ---------------------------------------------------------------------- tokenization
def render_prompt(tokenizer: Any, messages: list[dict[str, str]]) -> str:
    try:
        return tokenizer.apply_chat_template(
            messages, tokenize=False, add_generation_prompt=True, enable_thinking=False)
    except TypeError:
        # Non-Qwen tokenizers may not expose the enable_thinking switch.
        return tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)


def render_full(tokenizer: Any, messages: list[dict[str, str]]) -> str:
    try:
        return tokenizer.apply_chat_template(
            messages, tokenize=False, add_generation_prompt=False, enable_thinking=False)
    except TypeError:
        return tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=False)


def tokenize_example(tokenizer: Any, record: dict[str, Any], max_length: int) -> dict[str, Any]:
    prompt_text = render_prompt(tokenizer, record["prompt"])
    full_text = render_full(tokenizer, record["prompt"] + record["completion"])
    prompt_ids = tokenizer(prompt_text, add_special_tokens=False)["input_ids"]
    full_ids = tokenizer(full_text, add_special_tokens=False)["input_ids"]
    if full_ids[:len(prompt_ids)] != prompt_ids:
        raise ValueError(
            f"example {record['id']}: tokenizer rendered a prompt that is not a prefix of the "
            "full conversation; refusing to train with an unreliable loss mask"
        )
    if tokenizer.eos_token_id is not None and (not full_ids or full_ids[-1] != tokenizer.eos_token_id):
        full_ids = full_ids + [tokenizer.eos_token_id]
    if len(full_ids) > max_length:
        raise ValueError(
            f"example {record['id']}: {len(full_ids)} tokens exceeds --max-length {max_length}. "
            "Shorten the registry/request or increase --max-length; truncating would cut valid JSON."
        )
    if len(full_ids) == len(prompt_ids):
        raise ValueError(f"example {record['id']}: completion produced no trainable tokens")
    return {
        "input_ids": full_ids,
        "labels": [-100] * len(prompt_ids) + full_ids[len(prompt_ids):],
        "length": len(full_ids),
        "id": record["id"],
    }


class TokenizedDataset:
    def __init__(self, rows: list[dict[str, Any]]):
        self.rows = rows

    def __len__(self) -> int:
        return len(self.rows)

    def __getitem__(self, index: int) -> dict[str, Any]:
        return self.rows[index]


def make_collator(pad_token_id: int):
    import torch

    def collate(features: list[dict[str, Any]]) -> dict[str, Any]:
        longest = max(len(f["input_ids"]) for f in features)
        input_ids, labels, attention = [], [], []
        for feature in features:
            ids, lab = feature["input_ids"], feature["labels"]
            padding = longest - len(ids)
            input_ids.append(ids + [pad_token_id] * padding)
            labels.append(lab + [-100] * padding)
            attention.append([1] * len(ids) + [0] * padding)
        return {
            "input_ids": torch.tensor(input_ids, dtype=torch.long),
            "labels": torch.tensor(labels, dtype=torch.long),
            "attention_mask": torch.tensor(attention, dtype=torch.long),
        }

    return collate


# ------------------------------------------------------------------------- training
@dataclass
class RunInfo:
    started_at: float
    train_file: str
    eval_file: str | None
    train_sha256: str
    train_examples: int
    eval_examples: int
    schema_sha256: str


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--model", default="Qwen/Qwen3-8B", help="base model ID or local path")
    p.add_argument("--revision", default=None, help="pin an exact model revision/commit")
    p.add_argument("--train-file", type=Path, default=Path("training/data/train.jsonl"))
    p.add_argument("--eval-file", type=Path, default=None, help="held-out JSONL; preferred over a random split")
    p.add_argument("--output-dir", type=Path, default=Path("training/output/syrus-qwen3-8b-qlora"))
    # Planner prompts (instructions + registry + step observations) reach ~2.3k tokens.
    p.add_argument("--max-length", type=int, default=3072)
    p.add_argument("--validation-split", type=float, default=0.05,
                   help="used only when --eval-file is absent; set 0 to disable evaluation")
    p.add_argument("--epochs", type=float, default=3.0)
    p.add_argument("--max-steps", type=int, default=-1, help="-1 uses --epochs")
    p.add_argument("--learning-rate", type=float, default=1e-4)
    p.add_argument("--batch-size", type=int, default=1)
    p.add_argument("--grad-accum", type=int, default=16)
    p.add_argument("--lora-r", type=int, default=16)
    p.add_argument("--lora-alpha", type=int, default=32)
    p.add_argument("--lora-dropout", type=float, default=0.05)
    p.add_argument("--warmup-ratio", type=float, default=0.03)
    p.add_argument("--logging-steps", type=int, default=5)
    p.add_argument("--eval-steps", type=int, default=100)
    p.add_argument("--save-steps", type=int, default=100)
    p.add_argument("--save-total-limit", type=int, default=2)
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--max-samples", type=int, default=None, help="smoke-test limit after validation")
    p.add_argument("--resume-from-checkpoint", default=None)
    p.add_argument("--attn-implementation", default="sdpa", choices=["sdpa", "eager", "flash_attention_2"])
    p.add_argument("--dry-run", action="store_true", help="validate and tokenize without loading the model or GPU")
    p.add_argument("--validate-only", action="store_true",
                   help="offline check: schema, leakage and length estimate; needs no network, tokenizer or GPU")
    p.add_argument("--allow-no-eval", action="store_true",
                   help="permit training without held-out evaluation; not recommended")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.max_length < 256:
        raise SystemExit("--max-length must be at least 256")
    if args.batch_size < 1 or args.grad_accum < 1:
        raise SystemExit("--batch-size and --grad-accum must be positive")

    print(f"Loading and validating {args.train_file} ...")
    train_records = load_and_validate(args.train_file)
    if args.eval_file:
        eval_records = load_and_validate(args.eval_file)
        train_split = train_records
    else:
        train_split, eval_records = split_train_eval(train_records, args.validation_split, args.seed)
    if eval_records:
        assert_no_prompt_leakage(train_split, eval_records)
    elif not args.allow_no_eval:
        raise SystemExit(
            "No evaluation set. Provide --eval-file, use --validation-split > 0, "
            "or pass --allow-no-eval explicitly."
        )
    if args.max_samples:
        train_split = train_split[:args.max_samples]
    if not train_split:
        raise SystemExit("training set is empty")

    print(f"Validated {len(train_split)} train and {len(eval_records)} evaluation examples.")
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from leakcheck import benchmark_leaks
    leaks = benchmark_leaks(train_split + eval_records)
    if leaks:
        raise SystemExit("dataset overlaps the planner benchmark (results would not be comparable):\n  "
                         + "\n  ".join(leaks[:10]))
    print("Benchmark contamination check passed.")
    if args.validate_only:
        chars = [sum(len(m["content"]) for m in r["prompt"] + r["completion"]) for r in train_split]
        est = max(chars) // 3   # rough upper estimate of tokens without a tokenizer
        print(f"Longest example ~{est} tokens (estimate). Limit is {args.max_length}.")
        if est > args.max_length:
            raise SystemExit("some examples may exceed --max-length; run --dry-run with the tokenizer")
        print("Validation passed (offline, CPU only). No tokenizer, model or GPU was used.")
        return 0
    from transformers import AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(args.model, revision=args.revision, trust_remote_code=False)
    if tokenizer.pad_token_id is None:
        tokenizer.pad_token = tokenizer.eos_token
    if tokenizer.pad_token_id is None:
        raise SystemExit("tokenizer has no pad or EOS token")

    print("Tokenizing with completion-only loss masks ...")
    train_rows = [tokenize_example(tokenizer, r, args.max_length) for r in train_split]
    eval_rows = [tokenize_example(tokenizer, r, args.max_length) for r in eval_records]
    lengths = [r["length"] for r in train_rows]
    print(f"Token lengths: min={min(lengths)}, max={max(lengths)}, "
          f"mean={sum(lengths) / len(lengths):.0f}")

    if args.dry_run:
        print("Dry run passed. No model was loaded and no training was started.")
        return 0

    import torch
    import transformers
    from transformers import (AutoModelForCausalLM, BitsAndBytesConfig, Trainer,
                              TrainingArguments, set_seed)
    from peft import LoraConfig, get_peft_model, prepare_model_for_kbit_training

    if not torch.cuda.is_available():
        raise SystemExit("CUDA GPU not found. QLoRA training requires an NVIDIA GPU or a cloud GPU runtime.")
    vram_gb = torch.cuda.get_device_properties(0).total_memory / 2**30
    print(f"GPU: {torch.cuda.get_device_name(0)} ({vram_gb:.1f} GiB)")
    if vram_gb < 12:
        print("WARNING: Qwen3-8B QLoRA may exceed 8-12 GiB. Use a cloud GPU if this runs out of memory.",
              file=sys.stderr)
    set_seed(args.seed)

    bf16 = torch.cuda.is_bf16_supported()
    compute_dtype = torch.bfloat16 if bf16 else torch.float16
    quantization = BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_use_double_quant=True,
        bnb_4bit_compute_dtype=compute_dtype,
    )
    print(f"Loading {args.model} in 4-bit NF4 ...")
    model = AutoModelForCausalLM.from_pretrained(
        args.model,
        revision=args.revision,
        quantization_config=quantization,
        torch_dtype=compute_dtype,
        device_map={"": torch.cuda.current_device()},
        attn_implementation=args.attn_implementation,
        trust_remote_code=False,
    )
    model.config.use_cache = False
    model = prepare_model_for_kbit_training(model, use_gradient_checkpointing=True)
    lora = LoraConfig(
        r=args.lora_r,
        lora_alpha=args.lora_alpha,
        lora_dropout=args.lora_dropout,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
    )
    model = get_peft_model(model, lora)
    model.print_trainable_parameters()

    has_eval = bool(eval_rows)
    output_dir = args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    train_args = TrainingArguments(
        output_dir=str(output_dir),
        num_train_epochs=args.epochs,
        max_steps=args.max_steps,
        per_device_train_batch_size=args.batch_size,
        per_device_eval_batch_size=1,
        gradient_accumulation_steps=args.grad_accum,
        learning_rate=args.learning_rate,
        lr_scheduler_type="cosine",
        warmup_ratio=args.warmup_ratio,
        max_grad_norm=0.3,
        optim="paged_adamw_8bit",
        bf16=bf16,
        fp16=not bf16,
        gradient_checkpointing=True,
        gradient_checkpointing_kwargs={"use_reentrant": False},
        logging_steps=args.logging_steps,
        logging_first_step=True,
        eval_strategy="steps" if has_eval else "no",
        eval_steps=args.eval_steps if has_eval else None,
        save_strategy="steps",
        save_steps=args.save_steps,
        save_total_limit=args.save_total_limit,
        load_best_model_at_end=has_eval,
        metric_for_best_model="eval_loss" if has_eval else None,
        greater_is_better=False if has_eval else None,
        report_to=[],
        seed=args.seed,
        data_seed=args.seed,
        remove_unused_columns=False,
        save_safetensors=True,
    )
    trainer = Trainer(
        model=model,
        args=train_args,
        train_dataset=TokenizedDataset(train_rows),
        eval_dataset=TokenizedDataset(eval_rows) if has_eval else None,
        data_collator=make_collator(tokenizer.pad_token_id),
        processing_class=tokenizer,
    )

    from syrus.server.planner import PLAN_SCHEMA

    info = RunInfo(
        started_at=time.time(),
        train_file=str(args.train_file),
        eval_file=str(args.eval_file) if args.eval_file else None,
        train_sha256=file_sha256(args.train_file),
        train_examples=len(train_rows),
        eval_examples=len(eval_rows),
        schema_sha256=hashlib.sha256(
            json.dumps(PLAN_SCHEMA, sort_keys=True).encode()).hexdigest(),
    )
    metadata = {
        "run": info.__dict__,
        "model": args.model,
        "revision": args.revision,
        "args": vars(args),
        "torch": torch.__version__,
        "transformers": transformers.__version__,
        "cuda": torch.version.cuda,
        "gpu": torch.cuda.get_device_name(0),
        "precision": "bf16" if bf16 else "fp16",
    }
    (output_dir / "run_metadata.json").write_text(json.dumps(metadata, indent=2, default=str))

    print("Starting QLoRA training ...")
    train_result = trainer.train(resume_from_checkpoint=args.resume_from_checkpoint)
    metrics = train_result.metrics
    if has_eval:
        metrics.update(trainer.evaluate())
    trainer.save_metrics("train", metrics)
    trainer.save_state()

    adapter_dir = output_dir / "adapter"
    trainer.save_model(str(adapter_dir))
    tokenizer.save_pretrained(str(adapter_dir))
    (adapter_dir / "syrus_run.json").write_text(json.dumps({
        "base_model": args.model,
        "base_revision": args.revision,
        "schema_sha256": info.schema_sha256,
        "train_sha256": info.train_sha256,
        "metrics": metrics,
    }, indent=2, default=str))
    (adapter_dir / "README.md").write_text(
        f"# SYRUS planner QLoRA adapter\n\n"
        f"Base: `{args.model}` (revision `{args.revision or 'unpinned'}`)\n\n"
        f"This is an adapter, not a merged model. Evaluate it against the untouched base model "
        f"before deployment. Train SHA-256: `{info.train_sha256}`.\n"
    )
    print(f"Saved adapter to {adapter_dir}")
    print("Next: evaluate against the base model on held-out SYRUS scenarios before deploying.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError) as exc:
        sys.exit(f"error: {exc}")
