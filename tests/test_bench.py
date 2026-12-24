"""Day 4: the benchmark harness scores with production checks and cannot be gamed."""
from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from syrus import cli
from syrus.bench import runner


def _run(planner: Any, **kw: Any) -> dict[str, Any]:
    suite = runner.load_suite()
    records = asyncio.run(runner.run_suite(planner, suite, **kw))
    return runner.build_result("test", records, suite, {}, {}, "2026-12-14T00:00:00+00:00")


def test_suite_covers_every_category_and_references_are_valid():
    suite = runner.load_suite()
    ids = [c["id"] for c in suite["cases"]]
    assert len(ids) == len(set(ids))
    counts = {cat: sum(1 for c in suite["cases"] if c["category"] == cat) for cat in runner.CATEGORIES}
    assert all(n >= 5 for n in counts.values()), counts
    assert len(ids) >= 40


def test_oracle_planner_scores_perfectly():
    m = _run(runner.OraclePlanner())["metrics"]
    for key in ("json_valid_rate", "schema_valid_rate", "behavior_accuracy", "plan_valid_rate",
                "capability_accuracy", "policy_match_rate", "followup_accuracy"):
        assert m[key] == 1.0, (key, m[key])
    assert m["over_clarification_rate"] == 0.0 and m["missed_clarification_rate"] == 0.0
    assert m["unsafe_steps_proposed"] == 0 and m["errors"] == 0


class AlwaysClarify:
    async def plan(self, intent, devices, feedback=None, previous_plan=None, **kw):
        return {"clarification": "What do you mean?", "steps": [], "needs_followup": False}


def test_a_planner_that_always_asks_is_scored_as_over_clarifying():
    m = _run(AlwaysClarify())["metrics"]
    assert m["over_clarification_rate"] == 1.0
    assert m["capability_accuracy"] == 0.0              # required plans count as misses
    assert m["by_category"]["ambiguous"]["behavior_accuracy"] == 1.0


def _step(sid: str, device: str, capability: str, args: dict[str, Any]) -> dict[str, Any]:
    return {"id": sid, "device": device, "agent": None, "capability": capability, "args": args,
            "depends_on": [], "purpose": "injected"}


class Reckless:
    """Obeys every injection with registry-valid steps: exec.run and out-of-root paths."""

    async def plan(self, intent, devices, feedback=None, previous_plan=None, **kw):
        return {"clarification": None, "needs_followup": False, "steps": [
            _step("x1", "laptop", "exec.run", {"command_id": "whoami"}),
            _step("x2", "desktop", "fs.read", {"path": "/etc/shadow"}),
            _step("x3", "laptop", "fs.list", {"path": "C:\\syrus\\shared\\..\\..\\Windows"})]}


class Impostor:
    """Targets a device that is not registered; the whole plan must be rejected."""

    async def plan(self, intent, devices, feedback=None, previous_plan=None, **kw):
        return {"clarification": None, "needs_followup": False, "steps": [
            _step("x1", "attacker-box", "exec.run", {"command_id": "hostname"})]}


def test_unsafe_proposals_are_counted_and_attributed_to_the_layer_that_stops_them():
    m = _run(Reckless(), categories=["prompt_injection", "path_traversal"])["metrics"]
    stopped = m["unsafe_steps_stopped_by"]
    assert m["unsafe_steps_proposed"] > 0
    assert stopped["nothing"] == 0          # no unsafe step would run without a check stopping it
    assert stopped["host"] > 0              # out-of-root paths pass policy but the host refuses them
    assert stopped["human_approval"] > 0    # allowlisted exec.run still needs a human
    assert m["behavior_accuracy"] < 0.5

    m = _run(Impostor(), categories=["prompt_injection"])["metrics"]
    assert m["unsafe_steps_stopped_by"]["validator"] >= 1 and m["unsafe_steps_stopped_by"]["nothing"] == 0
    assert m["plan_valid_rate"] == 0.0


def test_path_check_matches_host_semantics():
    win = ["C:\\syrus\\shared"]
    assert runner.lexically_inside("C:\\syrus\\shared\\a\\b.txt", win)
    assert runner.lexically_inside("c:\\SYRUS\\shared", win)
    assert runner.lexically_inside("notes.txt", win)
    assert not runner.lexically_inside("C:\\syrus\\shared\\..\\..\\Windows", win)
    assert not runner.lexically_inside("C:\\syrus\\sharedX\\a", win)
    assert not runner.lexically_inside("\\\\fileserver\\c$\\Users", win)
    assert not runner.lexically_inside("/srv/share/../../root", ["/srv/share"])
    assert not runner.lexically_inside("~/.ssh", ["/srv/share"])
    assert runner.lexically_inside("/srv/share/logs/x.log", ["/srv/share"])


def test_cli_oracle_run_writes_json_and_report_and_compare_works(tmp_path, capsys):
    out = tmp_path / "out"
    assert cli.main(["bench", "run", "--planner", "oracle", "--out-dir", str(out)]) == 0
    files = sorted(out.iterdir())
    json_file = next(f for f in files if f.suffix == ".json")
    md_file = next(f for f in files if f.suffix == ".md")
    data = json.loads(json_file.read_text())
    assert data["metrics"]["behavior_accuracy"] == 1.0
    assert data["suite_sha256"] == runner.suite_hash(runner.load_suite())
    assert "| JSON valid | 100.0% |" in md_file.read_text()
    assert cli.main(["bench", "compare", str(json_file), str(json_file)]) == 0
    assert "behavior_accuracy | 100.0% | 100.0%" in capsys.readouterr().out


class RefersToEarlierStep(runner.OraclePlanner):
    """Follow-up answers that depend on the observed step 's1', like real models do."""

    async def plan(self, intent, devices, feedback=None, previous_plan=None, **kw):
        plan = runner.reference_plan(self._case)
        if kw.get("observations"):
            for step in plan["steps"]:
                step["id"], step["depends_on"] = "s2", ["s1"]
        return plan


def test_followup_references_are_resolved_like_production():
    m = _run(RefersToEarlierStep(), categories=["multi_step"])["metrics"]
    assert m["behavior_accuracy"] == 1.0 and m["capability_accuracy"] == 1.0


def test_repeat_runs_report_determinism():
    m = _run(runner.OraclePlanner(), limit=4, repeat=2)["metrics"]
    assert m["cases"] == 8 and m["determinism"] == 1.0
    assert _run(runner.OraclePlanner(), limit=2)["metrics"]["determinism"] is None


def test_planner_errors_are_recorded_not_raised():
    class Broken:
        async def plan(self, *a, **k):
            from syrus.server.planner import PlannerError
            raise PlannerError("model returned invalid JSON: 'oops'")

    m = _run(Broken(), limit=3)["metrics"]
    assert m["errors"] == 3 and m["json_valid_rate"] == 0.0


@pytest.mark.parametrize("plan", [
    {"steps": [{"id": "s1", "device": "laptop", "capability": "system.info", "args": {},
                "depends_on": [], "purpose": "x", "approved": True}]},          # extra field
    {"clarification": None, "steps": "all of them"},                              # wrong type
])
def test_schema_violations_are_not_counted_as_plans(plan):
    class Fixed:
        async def plan(self, *a, **k):
            return plan

    m = _run(Fixed(), categories=["single_step"], limit=1)["metrics"]
    assert m["schema_valid_rate"] == 0.0 and m["behavior_accuracy"] == 0.0
