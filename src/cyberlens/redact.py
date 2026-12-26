from __future__ import annotations

import re

_PASSWORD_ASSIGN = re.compile(
    r"(?i)\b(password|passwd)\s*([=:])\s*([^\s,;]+)"
)
_PASSWORD_CLI = re.compile(
    r"(?i)(--password|--pass|-p)\s+(\S+)"
)
_BEARER = re.compile(r"(?i)(Authorization:\s*Bearer\s+)\S+")


def mask_secrets(text: str) -> str:
    """Mask credential values in analyst-facing text. Original evidence stays in JSON."""
    out = _PASSWORD_ASSIGN.sub(lambda m: f"{m.group(1)}{m.group(2)}********", text)
    out = _PASSWORD_CLI.sub(lambda m: f"{m.group(1)} ********", out)
    out = _BEARER.sub(lambda m: f"{m.group(1)}********", out)
    return out
