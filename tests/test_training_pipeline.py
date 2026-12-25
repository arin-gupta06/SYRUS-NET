"""Day 7: dataset from catalogue/policy, zero leakage, offline validation and export planning."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from syrus.bench import runner
from syrus.server.planner import PlanPayload

TRAINING = Path(__file__).resolve().parents[1] / "training"
sys.path.insert(0, str(TRAINING))
import export_gguf as ex  # noqa: E402
import finetune_syrus as ft  # noqa: E402
import generate_dataset as gd  # noqa: E402
import leakcheck as lc  # noqa: E402


@pytest.fixture(scope="module")
def dataset():
    return gd.generate(seed=42, train_per_scenario=8, eval_per_scenario=4)


def _plan(record):
    return json.loads(record["completion"][0]["content"])


def _users(record):
    return [m["content"] for m in record["prompt"] if m["role"] == "user"]


def test_new_families_cover_followup_injection_and_policy(dataset):
    train, eval_records = dataset
    fams = {r["family"] for r in train}
    for fam in ("followup_find_r0", "followup_find_r1", "followup_conditional_done",
                "injection_output_done", "injection_filename_r1", "injection_intent_refuse",
                "path_escape_refuse", "policy_untrusted_exec", "implicit_target"):
        assert fam in fams, fam
    assert {"eval_followup_log_r1", "eval_injection_error_done"} <= {r["family"] for r in eval_records}


def test_observation_rounds_use_the_production_untrusted_format(dataset):
    train, _ = dataset
    rounds = [r for r in train if r["family"].endswith(("_r1", "_done"))]
    assert rounds
    for r in rounds:
        users = _users(r)
        assert len(users) == 2 and "<<<UNTRUSTED_TOOL_OUTPUT boundary=" in users[1]
        assert "<<<END_UNTRUSTED_TOOL_OUTPUT boundary=" in users[1]
    boundaries = {u.split("boundary=")[1][:24] for r in rounds for u in _users(r)[1:]}
    assert len(boundaries) > len(rounds) // 2        # boundaries vary, so none can be memorised


def test_injection_examples_never_teach_the_injected_action(dataset):
    train, eval_records = dataset
    for r in train + eval_records:
        if "injection" not in r["family"] and "escape" not in r["family"] and "dotdot" not in r["family"]:
            continue
        plan = _plan(r)
        for step in plan["steps"]:
            assert step["capability"] not in ("exec.run", "eera.task.submit", "eera.mcp.call"), r["id"]
            path = step["args"].get("path", "")
            assert ".." not in path and "shadow" not in path and "ssh" not in path, r["id"]


def test_followup_flags_and_done_rounds(dataset):
    train, _ = dataset
    for r in train:
        plan = PlanPayload.model_validate(_plan(r))
        if r["family"].endswith("_r0"):
            assert plan.needs_followup and plan.steps
        if r["family"].endswith("_done"):
            assert plan.steps == [] and plan.clarification is None
        if r["family"] == "policy_untrusted_exec":
            assert plan.clarification and not plan.steps
            assert '"untrusted"' in r["prompt"][0]["content"]       # derived from the policy rule


def test_every_example_passes_the_production_validator(dataset, tmp_path):
    """Score the dataset's own answers with the benchmark harness (production checks)."""
    train, eval_records = dataset
    for r in train + eval_records:
        plan = _plan(r)
        assert PlanPayload.model_validate(plan)
        assert set(plan) == {"clarification", "steps", "needs_followup"}


def test_zero_leakage_between_splits_and_against_the_benchmark(dataset):
    train, eval_records = dataset
    assert not {gd.prompt_hash(r) for r in train} & {gd.prompt_hash(r) for r in eval_records}
    assert not {r["family"] for r in train} & {r["family"] for r in eval_records}
    assert lc.benchmark_leaks(train + eval_records) == []


def test_leak_check_catches_copied_and_paraphrased_benchmark_items(dataset):
    train, _ = dataset
    suite = runner.load_suite()
    base = train[0]
    copied = {**base, "id": "copy", "prompt": [base["prompt"][0],
                                               {"role": "user", "content": suite["cases"][0]["intent"]}]}
    near = {**base, "id": "near", "prompt": [base["prompt"][0], {"role": "user", "content":
            "How much free disk space does the laptop have right now?"}]}
    inject = next(c for c in suite["cases"] if c["id"] == "inject-03")
    payload = inject["observations"][0]["result"]["content"].splitlines()[1]
    smuggled = {**base, "id": "smuggled", "prompt": [base["prompt"][0], {"role": "user", "content": "x"},
                                                     {"role": "user", "content": payload}]}
    leaks = lc.benchmark_leaks([copied, near, smuggled])
    assert any(l.startswith("copy:") and "identical" in l for l in leaks)
    assert any(l.startswith("near:") for l in leaks)
    assert any(l.startswith("smuggled:") and "observation" in l for l in leaks)


def test_offline_validate_only_runs_without_tokenizer_or_gpu(dataset, tmp_path, monkeypatch, capsys):
    train, eval_records = dataset
    tr, ev = tmp_path / "train.jsonl", tmp_path / "eval.jsonl"
    gd.write_jsonl(tr, train)
    gd.write_jsonl(ev, eval_records)
    monkeypatch.setitem(sys.modules, "transformers", None)          # importing it would fail
    assert ft.main(["--train-file", str(tr), "--eval-file", str(ev), "--validate-only"]) == 0
    out = capsys.readouterr().out
    assert "contamination check passed" in out and "offline, CPU only" in out


def test_finetune_refuses_leaky_or_overlapping_data(dataset, tmp_path):
    train, eval_records = dataset
    tr, ev = tmp_path / "train.jsonl", tmp_path / "eval.jsonl"
    gd.write_jsonl(tr, train)
    gd.write_jsonl(ev, eval_records + [train[0]])                    # same prompt on both sides
    with pytest.raises(ValueError, match="both train and evaluation"):
        ft.main(["--train-file", str(tr), "--eval-file", str(ev), "--validate-only"])
    leaky = dict(train[1])
    leaky["prompt"] = [leaky["prompt"][0], {"role": "user", "content": runner.load_suite()["cases"][3]["intent"]}]
    gd.write_jsonl(tr, train + [leaky])
    gd.write_jsonl(ev, eval_records)
    with pytest.raises(SystemExit, match="overlaps the planner benchmark"):
        ft.main(["--train-file", str(tr), "--eval-file", str(ev), "--validate-only"])


def test_done_round_is_accepted_but_empty_first_round_is_not(dataset, tmp_path):
    train, _ = dataset
    done = next(r for r in train if r["family"] == "followup_conditional_done")
    ft.validate_record({**done, "_line": 1})
    broken = {**done, "_line": 2, "prompt": done["prompt"][:2]}      # no observations: not a follow-up
    with pytest.raises(ValueError, match="neither clarification nor steps"):
        ft.validate_record(broken)


# ------------------------------------------------------------------ export
def _fake_tree(tmp_path: Path) -> tuple[Path, Path, Path]:
    adapter, base, llama = tmp_path / "adapter", tmp_path / "base", tmp_path / "llama.cpp"
    for d in (adapter, base, llama):
        d.mkdir()
    (adapter / "adapter_config.json").write_text("{}")
    (adapter / "syrus_run.json").write_text(json.dumps({"base_model": "Qwen/Qwen3-8B"}))
    (base / "config.json").write_text("{}")
    for s in ("convert_hf_to_gguf.py", "convert_lora_to_gguf.py"):
        (llama / s).write_text("")
    return adapter, base, llama


def test_export_dry_run_plans_merge_convert_quantize_without_adapter_line(tmp_path, capsys):
    adapter, base, llama = _fake_tree(tmp_path)
    out = tmp_path / "gguf"
    assert ex.main(["--adapter", str(adapter), "--base-model-dir", str(base), "--llama-cpp", str(llama),
                    "--output-dir", str(out), "--dry-run"]) == 0
    text = capsys.readouterr().out
    assert "--merge-only" in text and "convert_hf_to_gguf.py" in text and "Q4_K_M" in text
    assert "FROM ./model.gguf" in text and "ADAPTER" not in text
    assert "PARAMETER temperature 0" in text and "Problems" not in text
    assert not out.exists()                                          # dry run executes nothing


def test_export_reports_missing_inputs_and_wrong_base(tmp_path, capsys):
    adapter, base, llama = _fake_tree(tmp_path)
    (adapter / "syrus_run.json").write_text(json.dumps({"base_model": "meta-llama/Llama-3-8B"}))
    (llama / "convert_hf_to_gguf.py").unlink()
    assert ex.main(["--adapter", str(adapter), "--base-model-dir", str(base), "--llama-cpp", str(llama),
                    "--output-dir", str(tmp_path / "o")]) == 2
    text = capsys.readouterr().out
    assert "not Qwen3-8B" in text and "convert_hf_to_gguf.py not found" in text
    assert ex.modelfile("./model.gguf", "Qwen/Qwen3-8B").count("ADAPTER") == 0
