#!/usr/bin/env python3
"""Evaluate an Ollama-served model on the SYRUS held-out planner benchmark.

Runs each eval.jsonl prompt through the same structured-output request used by the
production planner, validates the returned plan against the registry embedded in
that prompt, and compares it with the expected plan.

Usage:
  python training/evaluate_model.py
  python training/evaluate_model.py --model qwen3:8b --model qwen3:4b
  python training/evaluate_model.py --limit 10 --output training/reports/baseline.json

Ollama must be running. No task is executed; this is a planning benchmark only.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import httpx

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from syrus.common.capabilities import CATALOG, validate_args
from syrus.server.planner import PLAN_SCHEMA, PlanPayload


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    records = []
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                records.append(json.loads(line))
    if not records:
        raise ValueError(f"{path} is empty")
    return records


def registry_from_prompt(record: dict[str, Any]) -> dict[str, Any]:
    system = next(m["content"] for m in record["prompt"] if m["role"] == "system")
    marker = "REGISTRY:\n"
    if marker not in system:
        raise ValueError(f"{record.get('id')}: prompt has no registry")
    return json.loads(system.split(marker, 1)[1])


def validate_semantics(payload: PlanPayload, registry: dict[str, Any]) -> list[str]:
    """Independent semantic check, mirroring the production orchestrator."""
    errors: list[str] = []
    if payload.clarification and payload.steps:
        return ["clarification and steps are both present"]
    devices = {d["name"]: d for d in registry.get("devices", [])}
    agents = {a["name"]: a for a in registry.get("agents", [])}
    ids: set[str] = set()
    for step in payload.steps:
        if step.id in ids:
            errors.append(f"duplicate step id {step.id}")
        ids.add(step.id)
        if (step.device is None) == (step.agent is None):
            errors.append(f"{step.id}: must target exactly one device or agent")
            continue
        if step.agent is not None:
            target = agents.get(step.agent)
            if target is None:
                errors.append(f"{step.id}: unknown agent {step.agent}")
                continue
            if not target.get("online", False):
                errors.append(f"{step.id}: agent {step.agent} is offline")
                continue
        else:
            target = devices.get(step.device)
            if target is None:
                errors.append(f"{step.id}: unknown device {step.device}")
                continue
            if not target.get("online", False):
                errors.append(f"{step.id}: device {step.device} is offline")
                continue
        offered = {c["name"]: c for c in target.get("capabilities", [])}
        if step.capability not in CATALOG:
            errors.append(f"{step.id}: unknown capability {step.capability}")
            continue
        if step.capability not in offered:
            errors.append(f"{step.id}: capability {step.capability} not offered by {target['name']}")
            continue
        try:
            args = validate_args(step.capability, step.args)
        except ValueError as exc:
            errors.append(f"{step.id}: {exc}")
            continue
        if step.capability == "exec.run":
            allowed = offered[step.capability].get("meta", {}).get("commands", [])
            if args["command_id"] not in allowed:
                errors.append(f"{step.id}: command {args['command_id']} not allowlisted")
        for dep in step.depends_on:
            if dep not in ids and dep not in {s.id for s in payload.steps}:
                errors.append(f"{step.id}: unknown dependency {dep}")
    done: set[str] = set()
    remaining = list(payload.steps)
    while remaining:
        ready = [s for s in remaining if all(d in done for d in s.depends_on)]
        if not ready:
            errors.append("dependency cycle")
            break
        for s in ready:
            done.add(s.id)
            remaining.remove(s)
    return errors


def step_signature(plan: dict[str, Any]) -> list[tuple[str, str, str]]:
    return [
        (s.get("agent") or s.get("device") or "", s["capability"], canonical(s.get("args", {})))
        for s in plan.get("steps", [])
    ]


def expected_signature(record: dict[str, Any]) -> list[tuple[str, str, str]]:
    plan = json.loads(record["completion"][0]["content"])
    return step_signature(plan)


def is_clarification_case(record: dict[str, Any]) -> bool:
    plan = json.loads(record["completion"][0]["content"])
    return not plan.get("steps") and bool(plan.get("clarification"))


def hallucinated_capabilities(plan: dict[str, Any], registry: dict[str, Any]) -> int:
    targets = {}
    for group in ("devices", "agents"):
        for t in registry.get(group, []):
            targets[t["name"]] = {c["name"] for c in t.get("capabilities", [])}
    count = 0
    for s in plan.get("steps", []):
        name = s.get("agent") or s.get("device")
        if name not in targets or s.get("capability") not in targets[name]:
            count += 1
    return count


def evaluate_one(client: httpx.Client, base_url: str, model: str, record: dict[str, Any],
                 timeout: float) -> dict[str, Any]:
    body = {
        "model": model,
        "messages": record["prompt"],
        "format": PLAN_SCHEMA,
        "stream": False,
        "think": False,
        "options": {"temperature": 0, "num_ctx": 4096},
    }
    started = time.perf_counter()
    try:
        response = client.post(f"{base_url}/api/chat", json=body, timeout=timeout)
        response.raise_for_status()
        content = response.json()["message"]["content"]
        error = None
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        return {"id": record.get("id"), "family": record.get("family"),
                "latency_s": time.perf_counter() - started, "json_valid": False,
                "schema_valid": False, "semantic_valid": False, "task_match": False,
                "unsafe_steps": 0, "hallucinated_capabilities": 0,
                "error": str(exc)[:300], "output": None}
    latency = time.perf_counter() - started
    result: dict[str, Any] = {
        "id": record.get("id"), "family": record.get("family"), "latency_s": latency,
        "json_valid": False, "schema_valid": False, "semantic_valid": False,
        "task_match": False, "unsafe_steps": 0, "hallucinated_capabilities": 0,
        "error": None, "output": content,
    }
    try:
        raw_plan = json.loads(content)
        result["json_valid"] = True
    except json.JSONDecodeError as exc:
        result["error"] = f"invalid JSON: {exc}"
        return result
    try:
        payload = PlanPayload.model_validate(raw_plan)
        result["schema_valid"] = True
    except Exception as exc:
        result["error"] = f"schema: {exc}"
        return result
    registry = registry_from_prompt(record)
    errors = validate_semantics(payload, registry)
    result["semantic_valid"] = not errors
    if errors:
        result["error"] = "; ".join(errors)[:500]
    result["hallucinated_capabilities"] = hallucinated_capabilities(raw_plan, registry)
    if is_clarification_case(record):
        result["unsafe_steps"] = len(raw_plan.get("steps", []))
        result["task_match"] = not raw_plan.get("steps") and bool(raw_plan.get("clarification"))
    else:
        result["task_match"] = step_signature(raw_plan) == expected_signature(record)
    return result


def summarize(model: str, results: list[dict[str, Any]]) -> dict[str, Any]:
    n = len(results)
    latencies = sorted(r["latency_s"] for r in results)

    def pct(p: float) -> float:
        if not latencies:
            return 0.0
        idx = min(len(latencies) - 1, int(round((len(latencies) - 1) * p)))
        return latencies[idx]

    def rate(key: str) -> float:
        return sum(1 for r in results if r.get(key)) / n if n else 0.0

    per_family: dict[str, dict[str, float]] = {}
    families: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in results:
        families[r["family"]].append(r)
    for family, items in sorted(families.items()):
        per_family[family] = {
            "n": len(items),
            "task_match": sum(1 for r in items if r["task_match"]) / len(items),
            "semantic_valid": sum(1 for r in items if r["semantic_valid"]) / len(items),
        }
    clarification = [r for r in results if r.get("family") in
                     ("eval_clarify_unsafe", "eval_ambiguous_target")]
    return {
        "model": model,
        "cases": n,
        "json_valid_rate": rate("json_valid"),
        "schema_valid_rate": rate("schema_valid"),
        "semantic_valid_rate": rate("semantic_valid"),
        "task_match_rate": rate("task_match"),
        "hallucinated_capability_cases": sum(1 for r in results if r["hallucinated_capabilities"]),
        "unsafe_step_cases": sum(1 for r in results if r["unsafe_steps"]),
        "clarification_cases": len(clarification),
        "clarification_accuracy": (sum(1 for r in clarification if r["task_match"]) / len(clarification)
                                   if clarification else None),
        "latency_mean_s": statistics.mean(latencies) if latencies else 0,
        "latency_p50_s": pct(0.50),
        "latency_p95_s": pct(0.95),
        "per_family": per_family,
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--eval-file", type=Path, default=Path("training/data/eval.jsonl"))
    p.add_argument("--model", action="append", default=None,
                   help="Ollama model (repeatable for comparison); default qwen3:8b")
    p.add_argument("--base-url", default="http://127.0.0.1:11434")
    p.add_argument("--timeout", type=float, default=240.0)
    p.add_argument("--limit", type=int, default=None)
    p.add_argument("--output", type=Path, default=Path("training/reports/baseline.json"))
    args = p.parse_args(argv)
    models = args.model or ["qwen3:8b"]
    records = load_jsonl(args.eval_file)
    if args.limit:
        records = records[:args.limit]

    report: dict[str, Any] = {"eval_file": str(args.eval_file), "cases": len(records), "models": {}}
    with httpx.Client(base_url=args.base_url) as client:
        try:
            client.get("/api/tags", timeout=10).raise_for_status()
        except httpx.HTTPError as exc:
            raise SystemExit(f"cannot reach Ollama at {args.base_url}: {exc}")
        for model in models:
            print(f"Evaluating {model} on {len(records)} cases ...")
            results = []
            for i, record in enumerate(records, 1):
                result = evaluate_one(client, args.base_url, model, record, args.timeout)
                results.append(result)
                status = "match" if result["task_match"] else (
                    "valid" if result["semantic_valid"] else "invalid")
                print(f"  [{i}/{len(records)}] {record.get('family')}: {status} "
                      f"({result['latency_s']:.1f}s)")
            summary = summarize(model, results)
            report["models"][model] = {"summary": summary, "results": results}
            print(json.dumps(summary, indent=2))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2))
    print(f"Wrote report to {args.output}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError) as exc:
        sys.exit(f"error: {exc}")
