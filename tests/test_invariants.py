"""Property-based invariant tests for policy, risk monitor, sensitive paths, and crypto."""
from __future__ import annotations

import random

from syrus.common import crypto
from syrus.common.security import is_sensitive_path
from syrus.server.monitor import assess_step
from syrus.server.policy import PolicyEngine

_TIER_ORDER = ("low", "medium", "high", "critical")


def test_policy_default_deny_property():
    rng = random.Random(42)
    policy = PolicyEngine({
        "default": "deny",
        "rules": [
            {"name": "allow-info", "effect": "allow", "match": {"capability": "system.info", "risk": "low"}},
            {"name": "confirm-fs", "effect": "confirm", "match": {"capability": "fs.*"}},
        ],
    })
    unknown_caps = ["shell.exec", "admin.wipe", "foo.bar", "net.raw", "db.drop", "exec.any"]
    for _ in range(100):
        cap = rng.choice(unknown_caps)
        risk = rng.choice(["low", "medium", "high"])
        dev = f"node-{rng.randint(0, 50)}"
        tags = [f"tag-{rng.randint(0, 10)}" for _ in range(rng.randint(0, 3))]
        dec = policy.decide(capability=cap, risk=risk, device_name=dev, device_tags=tags)
        assert dec.effect == "deny"
        assert dec.rule == "default"


def test_sensitive_path_invariants():
    paths = [
        r"C:\Users\alice\.ssh\id_rsa",
        "/home/alice/.ssh/id_ed25519",
        r"D:\app\.env",
        r"D:\app\.env.production",
        r"C:\secrets\control_ed25519.pem",
        r"C:\Users\alice\.syrus\server\admin_token",
    ]
    for p in paths:
        assert is_sensitive_path(p) is not None, f"expected sensitive: {p}"
        assert is_sensitive_path(p.upper()) is not None, f"expected case-insensitive sensitive: {p}"


def test_monitor_monotonicity_and_taint_invariants():
    rng = random.Random(1337)
    caps = ["fs.list", "fs.read", "fs.write", "fs.delete", "exec.run",
            "pilot.app.launch", "pilot.ui.click", "net.wifi_info", "system.lock"]
    risks = ["low", "medium", "high", "critical"]
    taints = ["owner", "system", "untrusted", "external", "tool_output", "model", "agent"]
    paths = ["", "C:/safe/notes.txt", r"C:\Users\u\.env", r"C:\Users\u\.ssh\id_ed25519"]

    for _ in range(150):
        cap = rng.choice(caps)
        declared = rng.choice(risks)
        taint = rng.choice(taints)
        path = rng.choice(paths)
        target_type = rng.choice(["device", "agent"])

        verdict = assess_step(
            capability=cap,
            args={"path": path} if path else {},
            declared_risk=declared,
            target_name="laptop",
            target_type=target_type,
            source_taint=taint,
        )
        # Never lowers risk below declared
        assert _TIER_ORDER.index(verdict.tier) >= _TIER_ORDER.index(declared)
        # Score stays bounded
        assert 0 <= verdict.score <= 100
        # Tainted steps always trigger taint_isolation and require human approval
        if taint in ("untrusted", "external", "tool_output", "model", "agent"):
            assert "taint_isolation" in verdict.principles
            assert verdict.requires_human
        # Sensitive paths always trigger least_privilege and require human approval
        if path and is_sensitive_path(path):
            assert "least_privilege" in verdict.principles
            assert verdict.requires_human


def test_canonical_key_order_invariance():
    rng = random.Random(99)
    for _ in range(50):
        keys = [f"k{i}" for i in range(8)]
        vals = [rng.choice([None, True, False, i, f"v{i}"]) for i in range(8)]
        pairs = list(zip(keys, vals))
        rng.shuffle(pairs)
        d1 = dict(pairs)
        rng.shuffle(pairs)
        d2 = dict(pairs)
        assert crypto.canonical(d1) == crypto.canonical(d2)

