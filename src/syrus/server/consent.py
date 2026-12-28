"""Scoped consent grants: explicit, expiring permission for repeated operations.

Grants can only satisfy a policy 'confirm' decision. They never override a deny,
and they never authorize high-risk capabilities (for example exec.run,
eera.mcp.call or eera.task.submit). High-risk operations always need fresh
human approval.
"""
from __future__ import annotations

import json
import posixpath
from typing import Any

ALLOWED_CONSTRAINT_KEYS = {"args_equal", "path_prefix", "tool", "command_id", "max_args_bytes"}


class ConstraintError(ValueError):
    pass


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def validate_constraints(constraints: Any) -> dict[str, Any]:
    if not isinstance(constraints, dict):
        raise ConstraintError("constraints must be a JSON object")
    unknown = set(constraints) - ALLOWED_CONSTRAINT_KEYS
    if unknown:
        raise ConstraintError(f"unsupported constraint keys: {sorted(unknown)}")
    if "args_equal" in constraints and not isinstance(constraints["args_equal"], dict):
        raise ConstraintError("args_equal must be an object")
    if "path_prefix" in constraints:
        if not isinstance(constraints["path_prefix"], str) or not constraints["path_prefix"].strip():
            raise ConstraintError("path_prefix must be a non-empty string")
    for key in ("tool", "command_id"):
        if key in constraints and (not isinstance(constraints[key], str)
                                   or not constraints[key].strip()):
            raise ConstraintError(f"{key} must be a non-empty string")
    if "max_args_bytes" in constraints:
        value = constraints["max_args_bytes"]
        if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 65536:
            raise ConstraintError("max_args_bytes must be an integer from 1 to 65536")
    return constraints


def _normalize_path(path: str) -> str:
    # Preserve case: case-insensitive matching could over-permit on Linux.
    return posixpath.normpath(path.replace("\\", "/"))


def _path_within(path: str, prefix: str) -> bool:
    path_n = _normalize_path(path)
    prefix_n = _normalize_path(prefix)
    return path_n == prefix_n or path_n.startswith(prefix_n.rstrip("/") + "/")


def constraints_match(constraints: dict[str, Any], args: dict[str, Any]) -> bool:
    if "args_equal" in constraints:
        for key, value in constraints["args_equal"].items():
            if key not in args or canonical(args[key]) != canonical(value):
                return False
    if "path_prefix" in constraints:
        path = args.get("path")
        if not isinstance(path, str) or not _path_within(path, constraints["path_prefix"]):
            return False
    for key in ("tool", "command_id"):
        if key in constraints and args.get(key) != constraints[key]:
            return False
    if "max_args_bytes" in constraints:
        if len(canonical(args).encode()) > constraints["max_args_bytes"]:
            return False
    return True


def select_grant(grants: list[dict[str, Any]], *, subject_type: str, subject_id: str,
                 capability: str, args: dict[str, Any], risk: str) -> dict[str, Any] | None:
    """Pick the narrowest matching grant. High-risk work is never grant-eligible."""
    if risk in ("high", "critical"):
        return None
    for grant in grants:
        if grant["subject_type"] != subject_type or grant["subject_id"] != subject_id:
            continue
        if grant["capability"] != capability:
            continue
        if constraints_match(grant["constraints"], args):
            return grant
    return None
