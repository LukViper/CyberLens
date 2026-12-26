from __future__ import annotations

import re
from dataclasses import dataclass

from cyberlens.http_parse import parse_access_log, url_decode
from cyberlens.schema import AttackHit

MODEL_VERSION = "attack-rules-v0.2"

# Detection signatures operate on normalised request fields.
# Patterns look for attack syntax already present in logs; they are not exploit recipes.
_SQLI = (
    re.compile(r"(?i)(?:'|\")\s*(?:or|and)\s+(?:'|\")?\s*\d"),
    re.compile(r"(?i)\bunion\s+select\b"),
    re.compile(r"(?i);\s*(?:drop|insert|update|delete|exec|execute)\b"),
    re.compile(r"(?i)\bor\s+1\s*=\s*1\b"),
    re.compile(r"(?i)'\s*or\s+'"),
    re.compile(r"(?i)\bdrop\s+table\b"),
    re.compile(r"(?i)\b(?:sleep|benchmark|pg_sleep)\s*\("),
    re.compile(r"(?i)\bwaitfor\s+delay\b"),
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
    re.compile(r"(?i)(?:/|\\)windows(?:/|\\)win\.ini\b"),
)
_PASSWD_PARAM = re.compile(r"(?i)(?:/|\\)etc(?:/|\\)(?:passwd|shadow)(?:$|[/?#&\s])")
_SQL_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_SQL_LINE_COMMENT = re.compile(r"--[^\n]*")
_LOG4J_LOOKUP = re.compile(r"\$\{(lower|upper):([^}]+)\}", re.I)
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


def normalize_web_input(value: str) -> str:
    """URL-decode, resolve Log4j lower/upper lookups, strip SQL comments, ignore case later."""
    cur = url_decode(value or "")
    for _ in range(6):
        nxt = _LOG4J_LOOKUP.sub(
            lambda m: m.group(2).lower() if m.group(1).lower() == "lower" else m.group(2).upper(),
            cur,
        )
        if nxt == cur:
            break
        cur = nxt
    cur = _SQL_COMMENT.sub(" ", cur)
    cur = _SQL_LINE_COMMENT.sub(" ", cur)
    return cur


def _fields_for_line(line: str) -> list[_ScanField]:
    req = parse_access_log(line)
    fields = [_ScanField("raw", line, normalize_web_input(line))]
    if req is None:
        return fields
    fields.append(_ScanField("request", req.path, normalize_web_input(req.path)))
    if req.user_agent:
        fields.append(_ScanField("user_agent", req.user_agent, normalize_web_input(req.user_agent)))
    if req.referer and req.referer != "-":
        fields.append(_ScanField("referer", req.referer, normalize_web_input(req.referer)))
    return fields


def _query_of(path: str) -> str:
    return path.split("?", 1)[1] if "?" in path else ""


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
                # /etc/passwd in a documentation path is not a traversal parameter.
                if kind == "traversal" and "etc" in matched.lower() and "passwd" in matched.lower():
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
    req = parse_access_log(line)
    if req is not None:
        query = normalize_web_input(_query_of(req.decoded_path) or _query_of(req.path))
        m = _PASSWD_PARAM.search(query)
        if m:
            hits.append(
                AttackHit(
                    kind="traversal",
                    field="parameter",
                    evidence=m.group(0),
                    decoded=query,
                    pattern=_PASSWD_PARAM.pattern,
                    confidence=0.95,
                )
            )
    else:
        # Non-access logs: only treat passwd/shadow as sensitive when a parameter or traversal is present.
        raw = normalize_web_input(line)
        if ("../" in raw or "..\\" in raw or "=" in raw) and _PASSWD_PARAM.search(raw):
            m = _PASSWD_PARAM.search(raw)
            if m:
                hits.append(
                    AttackHit(
                        kind="traversal",
                        field="raw",
                        evidence=m.group(0),
                        decoded=raw,
                        pattern=_PASSWD_PARAM.pattern,
                        confidence=0.9,
                    )
                )
    # Prefer request/UA/parameter hits over the catch-all raw scan when both fire.
    specific = [h for h in hits if h.field != "raw"]
    return specific or hits
