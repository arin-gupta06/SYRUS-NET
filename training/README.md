# SYRUS-NET model fine-tuning

This directory contains a complete QLoRA supervised fine-tuning script for the SYRUS
planner. It trains a LoRA adapter, not a new foundation model.

**Do not train on the smoke-test file.** It exists only to verify the pipeline. Real
training needs a reviewed dataset built from the benchmark's actual failure cases.

## What the script does

- Loads Qwen3-8B in 4-bit NF4 with double quantization.
- Adds LoRA adapters to attention and MLP projection layers.
- Uses completion-only loss: prompts and registry text are masked.
- Disables Qwen3 thinking mode while rendering prompts, matching direct JSON planning.
- Validates every completion against `syrus.server.planner.PlanPayload`, the same
  schema used by the running planner.
- Rejects truncated examples instead of silently cutting off JSON.
- Detects exact train/evaluation prompt leakage and benchmark contamination (`leakcheck.py`).
- Saves the adapter, tokenizer, metrics and dataset/schema hashes.

## Files

- `finetune_syrus.py` — QLoRA supervised fine-tuning (with `--validate-only` and `--dry-run`).
- `generate_dataset.py` — deterministic synthetic dataset generator.
- `leakcheck.py` — checks training/eval JSONL files for exact, near-duplicate, or observation leaks from `syrus.bench`.
- `export_gguf.py` — merges a trained LoRA adapter into the bf16 base, converts/quantizes to GGUF via `llama.cpp`, and writes an Ollama `Modelfile`.
- `evaluate_model.py` — held-out planning benchmark for Ollama models.
- `data/train.jsonl`, `data/eval.jsonl`, `data/manifest.json` — generated dataset.
- `data/smoke_test.jsonl` — pipeline smoke test only.

## Generate a dataset

```bash
python training/generate_dataset.py
```

The generator uses the production planner prompt, schema and capability validators.
Train and evaluation use different device/agent names and disjoint scenario
families, including multi-step follow-up rounds (`needs_followup` and
`UNTRUSTED_TOOL_OUTPUT`), prompt-injection refusal, path-escape refusal,
policy-derived untrusted execution, and implicit target resolution. It writes
`training/data/train.jsonl`, `eval.jsonl` and a manifest with file hashes.
These are synthetic examples for bootstrapping; review and expand them with
real, non-sensitive operational cases before production training.

Check a dataset for benchmark contamination:

```bash
python training/leakcheck.py training/data/train.jsonl training/data/eval.jsonl
```

## Benchmark before training

Start Ollama, then:

```bash
python training/evaluate_model.py --model qwen3:8b --model qwen3:4b
```

The report records JSON/schema validity, semantic validity, task match,
hallucinated capabilities, unsafe steps, per-family results and p50/p95 latency.
No plan is executed by this benchmark. Use the report to decide what fine-tuning
must fix.

## Dataset contract

JSONL, one object per line:

```json
{
  "id": "optional-id",
  "prompt": [
    {"role": "system", "content": "full planner instructions and registry"},
    {"role": "user", "content": "user request"}
  ],
  "completion": [
    {"role": "assistant", "content": "{\"clarification\":null,\"steps\":[],\"needs_followup\":false}"}
  ]
}
```

Use the production `SYSTEM_PROMPT` and the registry format produced by the
orchestrator. Include examples for:

- Device and capability selection.
- Direct Eera/agent delegation.
- Clarification when targets or commands are missing.
- Permission-aware plans.
- Offline devices and failure recovery.
- Prompt-injection and unsafe-request refusal.
- Schema-valid plans with dependencies.

Keep a separate, deduplicated evaluation set. Do not put near-duplicate examples
on both sides of the split.

## Setup

Use a Linux cloud GPU (Kaggle, Colab or a rented A100/H100) where possible. Qwen3-8B
QLoRA may exceed an 8 GB laptop GPU. Install a CUDA-enabled PyTorch build first, then:

```bash
pip install -r training/requirements.txt
pip install -e .
```

## Validate first (no GPU)

Offline validation (no network, tokenizer or GPU — checks schema, split overlap,
benchmark contamination and length estimates):

```bash
python training/finetune_syrus.py \
  --train-file training/data/train.jsonl \
  --eval-file training/data/eval.jsonl \
  --validate-only
```

Full tokenization dry-run (downloads tokenizer, checks `--max-length` without
loading model weights):

```bash
python training/finetune_syrus.py \
  --train-file training/data/train.jsonl \
  --eval-file training/data/eval.jsonl \
  --dry-run
```

A tiny pipeline smoke test (downloads the tokenizer, then stops before model
loading):

```bash
python training/finetune_syrus.py \
  --train-file training/data/smoke_test.jsonl \
  --validation-split 0.25 \
  --dry-run
```

## Train

```bash
python training/finetune_syrus.py \
  --train-file training/data/train.jsonl \
  --eval-file training/data/eval.jsonl \
  --output-dir training/output/syrus-qwen3-8b-qlora \
  --max-length 2048 \
  --epochs 3 \
  --batch-size 1 \
  --grad-accum 16 \
  --learning-rate 1e-4 \
  --eval-steps 100 \
  --save-steps 100
```

Resume an interrupted run:

```bash
python training/finetune_syrus.py \
  --train-file training/data/train.jsonl \
  --eval-file training/data/eval.jsonl \
  --output-dir training/output/syrus-qwen3-8b-qlora \
  --resume-from-checkpoint training/output/syrus-qwen3-8b-qlora/checkpoint-200
```

## Output, GGUF export and deployment

`training/output/syrus-qwen3-8b-qlora/adapter` contains the LoRA adapter, tokenizer,
metrics and `syrus_run.json`. It is not a merged model.

To export for Ollama (which requires a merged GGUF rather than an `ADAPTER` line),
run `export_gguf.py` on the training machine with a local `Qwen/Qwen3-8B` snapshot
and a `llama.cpp` checkout:

```bash
python training/export_gguf.py \
  --adapter training/output/syrus-qwen3-8b-qlora/adapter \
  --base-model-dir /path/to/Qwen3-8B \
  --llama-cpp /path/to/llama.cpp \
  --tag syrus-planner:qlora \
  --dry-run
```

Remove `--dry-run` to merge, convert, quantize (`Q4_K_M` by default) and write
`Modelfile`, then register and benchmark it with:

```bash
ollama create syrus-planner:qlora -f training/output/gguf/Modelfile
syrus bench run --model qwen3:8b
syrus bench run --model syrus-planner:qlora
syrus bench compare bench-results/<base>.json bench-results/<tag>.json
```

Before deployment:

1. Run the same held-out benchmark against the untouched base model and the exported tag.
2. Compare plan validity, tool-call validity, device selection, permission compliance,
   hallucinated capabilities, recovery quality and latency.
3. Keep the adapter/model only if it improves the target metrics without weakening safety.
4. Verify the base model license and record the exact checkpoint, revision, dataset
   version and training arguments.

`finetune_syrus.py` intentionally does not merge or deploy the adapter. Deployment is a
separate gated step after evaluation.

## Sources for the training approach

- [TRL SFT documentation](https://huggingface.co/docs/trl/sft_trainer) for
  prompt-completion SFT and completion-only loss.
- [Qwen3-8B model card](https://huggingface.co/Qwen/Qwen3-8B) for Qwen3 requirements
  and the `enable_thinking` switch.
