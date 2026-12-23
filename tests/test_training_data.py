from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from syrus.server.planner import PlanPayload

TRAINING = Path(__file__).resolve().parents[1] / "training"
sys.path.insert(0, str(TRAINING))
import evaluate_model as ev  # noqa: E402
import generate_dataset as gd  # noqa: E402


def test_generator_produces_valid_disjoint_splits():
    train, eval_records = gd.generate(seed=7, train_per_scenario=2, eval_per_scenario=2)
    assert train and eval_records
    train_hashes = {gd.prompt_hash(r) for r in train}
    eval_hashes = {gd.prompt_hash(r) for r in eval_records}
    assert not train_hashes & eval_hashes
    assert not {r["family"] for r in train} & {r["family"] for r in eval_records}
    for record in train + eval_records:
        plan = json.loads(record["completion"][0]["content"])
        payload = PlanPayload.model_validate(plan)
        registry = ev.registry_from_prompt(record)
        assert ev.validate_semantics(payload, registry) == []


def test_evaluator_accepts_expected_plans_and_detects_hallucination():
    _, eval_records = gd.generate(seed=3, train_per_scenario=1, eval_per_scenario=1)
    for record in eval_records:
        plan = json.loads(record["completion"][0]["content"])
        payload = PlanPayload.model_validate(plan)
        registry = ev.registry_from_prompt(record)
        assert ev.validate_semantics(payload, registry) == []
        assert ev.step_signature(plan) == ev.expected_signature(record)
        assert ev.hallucinated_capabilities(plan, registry) == 0

    record = eval_records[0]
    registry = ev.registry_from_prompt(record)
    bad = {"clarification": None, "steps": [{
        "id": "s1", "device": "ghost", "agent": None, "capability": "fs.delete",
        "args": {}, "depends_on": [], "purpose": "hallucinate"}]}
    assert ev.hallucinated_capabilities(bad, registry) == 1
    errors = ev.validate_semantics(PlanPayload.model_validate(bad), registry)
    assert any("unknown device" in e or "unknown capability" in e for e in errors)


def test_generated_files_match_manifest_if_present():
    data = TRAINING / "data"
    manifest_path = data / "manifest.json"
    if not manifest_path.exists():
        pytest.skip("dataset not generated")
    import hashlib
    manifest = json.loads(manifest_path.read_text())
    assert hashlib.sha256((data / "train.jsonl").read_bytes()).hexdigest() == manifest["train_sha256"]
    assert hashlib.sha256((data / "eval.jsonl").read_bytes()).hexdigest() == manifest["eval_sha256"]
