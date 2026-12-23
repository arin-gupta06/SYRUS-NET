from syrus.server.policy import PolicyEngine, PolicyError


def test_first_match_and_default_deny():
    p = PolicyEngine({"default": "deny", "rules": [
        {"name": "block-exec-untrusted", "match": {"capability": "exec.*", "tag": "untrusted"}, "effect": "deny"},
        {"name": "low", "match": {"risk": "low"}, "effect": "allow"},
        {"name": "sensitive", "match": {"risk": ["medium", "high"]}, "effect": "confirm"},
    ]})
    assert p.decide(capability="system.info", risk="low", device_name="a", device_tags=[]).effect == "allow"
    assert p.decide(capability="exec.run", risk="high", device_name="a", device_tags=["untrusted"]).rule == "block-exec-untrusted"
    assert p.decide(capability="exec.run", risk="high", device_name="a", device_tags=[]).effect == "confirm"
    assert p.decide(capability="future.unknown", risk="unknown", device_name="a", device_tags=[]).effect == "deny"


def test_invalid_policy_fails_at_load():
    try:
        PolicyEngine({"rules": [{"match": {"bogus": 1}, "effect": "allow"}]})
    except PolicyError:
        return
    raise AssertionError("invalid policy accepted")
