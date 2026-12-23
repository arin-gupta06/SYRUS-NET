"""Redact credentials and private material before data is persisted or logged."""
from __future__ import annotations

import re
from typing import Any

SECRET_VALUE = "[REDACTED_SECRET]"

PATTERNS = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
               re.DOTALL),
    re.compile(r"\bBearer\s+[A-Za-z0-9_\-\.=]{16,}", re.IGNORECASE),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
]

SENSITIVE_KEYS = {
    "password", "passwd", "secret", "token", "access_token", "refresh_token", "api_key",
    "apikey", "private_key", "authorization", "cookie", "credential", "credentials",
}


def _is_sensitive_key(key: str) -> bool:
    k = key.lower().replace("-", "_")
    return k in SENSITIVE_KEYS or k.endswith("_password") or k.endswith("_secret") \
        or k.endswith("_token") or k.endswith("_api_key")


def redact_text(text: str) -> str:
    result = text
    for pattern in PATTERNS:
        result = pattern.sub(SECRET_VALUE, result)
    return result


def redact_value(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact_value(v) for v in value]
    if isinstance(value, tuple):
        return tuple(redact_value(v) for v in value)
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if isinstance(key, str) and _is_sensitive_key(key):
                out[key] = SECRET_VALUE
            else:
                out[key] = redact_value(item)
        return out
    return value
