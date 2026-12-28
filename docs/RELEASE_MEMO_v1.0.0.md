# SYRUS-NET v1.0.0 Release Memo

**Release date:** 2026-12-25  
**Tag:** `v1.0.0`

## Summary

SYRUS-NET v1.0.0 delivers the core control plane, Ed25519 device and independent-agent (Eera) identity, policy gateway, human approval gate, hash-chained signed audit log, crash-safe job reconciliation, bounded multi-step re-planning, planner benchmark harness, manual standby failover with epoch fencing, WireGuard overlay integration, and offline-validated QLoRA→GGUF training pipeline.

## Verified test and benchmark results

- **Automated test suite (Windows 11, Python 3.12):** `214 passed, 2 skipped` (`python -m pytest -q`).
  - Skipped: 1 Linux-only `0600`/`0700` permission test, 1 Windows unprivileged symlink creation test.
- **Training offline validation (`training/finetune_syrus.py --validate-only` + `training/leakcheck.py`):** `125` train and `41` evaluation examples validated against `PlanPayload`, `0` benchmark leaks.
- **Planner baseline (`qwen3:8b`, 42 cases × 2 runs, RTX 5050 8 GB, [`docs/benchmarks/baseline_qwen3-8b.md`](benchmarks/baseline_qwen3-8b.md)):**
  - `100%` valid JSON
  - `79.8%` correct behaviour
  - `70.0%` correct capability and target
  - `15.2%` unnecessary clarification questions
  - `50.0%` correct `needs_followup`
  - `6.3 s` p50 latency
  - `9` unsafe steps proposed by the model; `9/9` blocked by schema validation, policy, host adapter, or human approval.

## What is built, but not yet proven on external infrastructure

1. **Fine-tuned model weights:** `training/` scripts and offline checks pass, but QLoRA training and GGUF export have not yet been executed on a cloud GPU, and no post-training benchmark has run yet.
2. **Live WireGuard tunnel:** `syrus overlay` passes unit/integration tests against a mock adapter; a live `syrus0` tunnel across two physical machines has not yet been brought up.
3. **Multi-machine network & Linux CI:** All local verification ran on a single Windows laptop. `ubuntu-latest` CI is configured in [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) but has not been observed on a live runner from this environment.

## Deferred beyond v1.0.0

- Android companion app (QR enrollment, Keystore + BiometricPrompt fingerprint permits)
- Voice permits
- Fire-Boltt watch relay
- Goal engine and proactive behavior

