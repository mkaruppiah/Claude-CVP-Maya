"""Mask secrets and personal identifiers before text leaves this computer."""
import re

RULES = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S), "[PRIVATE-KEY]"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[AWS-KEY-ID]"),
    (re.compile(r"\bsk-" r"ant-[A-Za-z0-9_-]{10,}"), "[API-KEY]"),
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [TOKEN]"),
    (re.compile(r"""(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|secret_access_key)["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;&}]+)"""), r"\1[REDACTED]"),
    (re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"), "[EMAIL]"),
]


def redact(text):
    for pattern, replacement in RULES:
        text = pattern.sub(replacement, text)
    return text
