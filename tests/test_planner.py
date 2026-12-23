import pytest
from pydantic import ValidationError

from syrus.server.planner import PLAN_SCHEMA, PlanPayload, Planner


def _step(**kw):
    base = {"id": "s1", "device": "laptop", "capability": "system.info", "args": {},
            "depends_on": [], "purpose": "check"}
    base.update(kw)
    return base


def test_schema_is_closed():
    assert PLAN_SCHEMA["additionalProperties"] is False
    assert PLAN_SCHEMA["properties"]["steps"]["items"]["additionalProperties"] is False


@pytest.mark.parametrize("plan", [
    {"steps": [_step()], "extra": 1},
    {"steps": [{"id": "s1", "device": "laptop", "capability": "system.info", "args": []}]},
    {"steps": [_step(id="bad id")]},
    {"steps": [_step(depends_on="s0")]},
    {"steps": [_step()], "clarification": {"text": "ambiguous"}},
])
def test_plan_payload_rejects_malformed_shapes(plan):
    with pytest.raises(ValidationError):
        PlanPayload.model_validate(plan)


def test_repair_messages_include_previous_plan():
    p = Planner()
    prev = {"clarification": None, "steps": [_step()]}
    msgs = p._messages("do it", [], "- bad argument", prev)
    assert [m["role"] for m in msgs] == ["system", "user", "assistant", "user"]
    assert "bad argument" in msgs[-1]["content"]
    assert msgs[-2]["content"] == '{"clarification": null, "steps": [{"id": "s1", "device": "laptop", "capability": "system.info", "args": {}, "depends_on": [], "purpose": "check"}]}'
