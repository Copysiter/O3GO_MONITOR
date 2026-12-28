from __future__ import annotations

import re


def redact(text: str, secrets=()) -> str:
    text = str(text)
    for secret in secrets:
        if secret and len(secret) >= 4:
            text = text.replace(secret, "[REDACTED]")
    text = re.sub(r"(?i)((?:https?|socks[45])://)[^/\s:@]+:[^@\s]+@", r"\1[REDACTED]@", text)
    text = re.sub(r"(?i)(bearer\s+)[a-z0-9._~+/-]+=*", r"\1[REDACTED]", text)
    text = re.sub(r"\b\d{6,}:[a-zA-Z0-9_-]{20,}\b", "[REDACTED]", text)
    text = re.sub(
        r"""(?ix)((?:password|passwd|secret|token|api[_-]?key|authorization|cookie)["']?\s*[:=]\s*["']?)[^\s,;"'}]+""",
        r"\1[REDACTED]",
        text,
    )
    text = re.sub(r"(?i)/login\s+\S+", "/login [REDACTED]", text)
    text = re.sub(
        r"(?<!\w)\+?\d[\d ()-]{8,}\d(?!\w)",
        lambda m: "[PHONE]" if len(re.sub(r"\D", "", m[0])) >= 11 else m[0],
        text,
    )
    return text


def scrub(value, secrets=()):
    if isinstance(value, dict):
        return {
            key: "[REDACTED]"
            if re.search(r"(?i)(password|passwd|secret|token|api[_-]?key|authorization|cookie)", str(key))
            else scrub(item, secrets)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [scrub(item, secrets) for item in value]
    if isinstance(value, str):
        return redact(value, secrets)
    return value
