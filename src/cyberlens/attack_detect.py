from __future__ import annotations

import re
from dataclasses import dataclass

from cyberlens.http_parse import parse_access_log, url_decode
from cyberlens.schema import AttackHit

MODEL_VERSION = "attack-rules-v0.1"

# Detection signatures operate on URL-decoded request fields.
# Patterns look for attack syntax already present in logs; they are not exploit recipes.
_SQLI = (
    re.compile(r"(?i)(?:'|\")\s*(?:or|and)\s+(?:'|\")?\s*\d"),
    re.compile(r"(?i)\bunion\s+select\b"),
    re.compile(r"(?i);\s*(?:drop|insert|update|delete|exec|execute)\b"),
    re.compile(r"(?i)\bor\s+1\s*=\s*1\b"),
    re.compile(r"(?i)'\s*or\s+'"),
    re.compile(r"(?i)\bdrop\s+table\b"),
)
_XSS = (
    re.compile(r"(?i)<\s*script\b"),
    re.compile(r"(?i)<\s*img\b[^>]*\bonerror\s*="),
    re.compile(r"(?i)\bon(?:error|load|click|mouseover)\s*="),
    re.compile(r"(?i)javascript\s*:"),
    re.compile(r"(?i)<\s*iframe\b"),
    re.compile(r"(?i)<\s*svg\b[^>]*\bonload\s*="),
)
_TRAVERSAL = (
    re.compile(r"(?i)(?:\.\./|\.\.\\)"),
    re.compile(r"(?i)(?:/|\\)etc(?:/|\\)passwd\b"),
    re.compile(r"(?i)(?:/|\\)windows(?:/|\\)win\.ini\b"),
)
_CMDI = (
    re.compile(r"(?i)[;|`]\s*(?:cat|whoami|id|uname|wget|curl|nc|bash|sh|python|perl)\b"),
    re.compile(r"\$\([^)]+\)"),
    re.compile(r"(?i)&&\s*(?:cat|whoami|id|uname)\b"),
)
_JNDI = (
    re.compile(r"(?i)\$\{\s*jndi\s*:"),
    re.compile(r"(?i)\$\{[^}]*\$\{[^}]*jndi"),
)

_RULES: tuple[tuple[str, tuple[re.Pattern[str], ...]], ...] = (
    ("jndi", _JNDI),
    ("sqli", _SQLI),
    ("xss", _XSS),
    ("traversal", _TRAVERSAL),
    ("command_injection", _CMDI),
)


@dataclass
class _ScanField:
    name: str
    raw: str
    decoded: str


def _fields_for_line(line: str) -> list[_ScanField]:
    req = parse_access_log(line)
    fields = [_ScanField("raw", line, url_decode(line))]
    if req is None:
        return fields
    fields.append(_ScanField("request", req.path, req.decoded_path))
    if req.user_agent:
        fields.append(_ScanField("user_agent", req.user_agent, req.decoded_user_agent))
    if req.referer and req.referer != "-":
        fields.append(_ScanField("referer", req.referer, req.decoded_referer))
    return fields


def detect_attacks(line: str) -> list[AttackHit]:
    hits: list[AttackHit] = []
    seen: set[tuple[str, str, str]] = set()
    for field in _fields_for_line(line):
        haystacks = (field.decoded, field.raw)
        for kind, patterns in _RULES:
            for pat in patterns:
                matched = None
                for hay in haystacks:
                    m = pat.search(hay)
                    if m:
                        matched = m.group(0)
                        break
                if not matched:
                    continue
                key = (kind, field.name, matched.lower())
                if key in seen:
                    continue
                seen.add(key)
                hits.append(
                    AttackHit(
                        kind=kind,
                        field=field.name,
                        evidence=matched,
                        decoded=field.decoded,
                        pattern=pat.pattern,
                        confidence=0.95,
                    )
                )
                break
    # Prefer request/UA hits over the catch-all raw scan when both fire.
    specific = [h for h in hits if h.field != "raw"]
    return specific or hits
