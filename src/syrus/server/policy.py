"""Policy gateway: the authoritative allow / deny / confirm decision, outside the model."""
from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import yaml

EFFECTS = {"allow", "deny", "confirm"}


@dataclass(frozen=True)
class Decision:
    effect: str  # allow | deny | confirm
    rule: str
    reason: str


class PolicyError(ValueError):
    pass


class PolicyEngine:
    def __init__(self, doc: dict[str, Any]):
        self.default = doc.get("default", "deny")
        if self.default not in EFFECTS:
            raise PolicyError(f"default must be one of {sorted(EFFECTS)}")
        self.rules: list[dict[str, Any]] = doc.get("rules", [])
        for i, rule in enumerate(self.rules):
            if rule.get("effect") not in EFFECTS:
                raise PolicyError(f"rule #{i} has invalid effect {rule.get('effect')!r}")
            unknown = set(rule.get("match", {})) - {"capability", "risk", "device", "tag"}
            if unknown:
                raise PolicyError(f"rule #{i} has unknown match keys {sorted(unknown)}")

    @classmethod
    def load(cls, path: Path) -> "PolicyEngine":
        return cls(yaml.safe_load(path.read_text(encoding="utf-8")) or {})

    @staticmethod
    def _as_list(v: Any) -> list[str]:
        return [v] if isinstance(v, str) else list(v)

    def _matches(self, rule: dict[str, Any], *, capability: str, risk: str,
                 device_name: str, device_tags: list[str]) -> bool:
        m = rule.get("match", {})
        if "capability" in m and not any(fnmatchcase(capability, p) for p in self._as_list(m["capability"])):
            return False
        if "risk" in m and risk not in self._as_list(m["risk"]):
            return False
        if "device" in m and not any(fnmatchcase(device_name.lower(), p.lower()) for p in self._as_list(m["device"])):
            return False
        if "tag" in m and not set(self._as_list(m["tag"])) & set(device_tags):
            return False
        return True

    def decide(self, *, capability: str, risk: str, device_name: str, device_tags: list[str]) -> Decision:
        """First matching rule wins; otherwise the default applies."""
        for rule in self.rules:
            if self._matches(rule, capability=capability, risk=risk,
                             device_name=device_name, device_tags=device_tags):
                return Decision(rule["effect"], rule.get("name", "unnamed"), rule.get("reason", ""))
        return Decision(self.default, "default", "no rule matched")
