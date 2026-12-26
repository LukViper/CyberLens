from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

from cyberlens.patterns import (
    DOMAIN_RE,
    FILE_RE,
    IP_RE,
    OS_RE,
    PORT_RE,
    PROCESS_RE,
    TIMESTAMP_PATTERNS,
    USER_STOP,
    USERNAME_PATTERNS,
    VERSION_RE,
)
from cyberlens.schema import Entity

MODEL_VERSION = "t2-regex-gazetteer-v0.3"


def _data_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "data"


@lru_cache(maxsize=1)
def software_gazetteer() -> list[str]:
    path = _data_dir() / "products.json"
    names: list[str] = []
    if path.exists():
        for row in json.loads(path.read_text(encoding="utf-8")):
            names.extend(row.get("aliases", []))
            names.append(row.get("name", ""))
            names.append(row.get("product_id", "").replace("_", " "))
    names = [n for n in names if n and n.lower() not in {"kernel", "ssh", "wp", "java"}]
    names.sort(key=len, reverse=True)
    seen: set[str] = set()
    out: list[str] = []
    for n in names:
        key = n.lower()
        if key not in seen:
            seen.add(key)
            out.append(n)
    return out


def _overlap(a: int, b: int, occupied: list[tuple[int, int]]) -> bool:
    return any(not (b <= s or a >= e) for s, e in occupied)


def extract_entities_regex(text: str) -> list[Entity]:
    candidates: list[Entity] = []

    def add(etype: str, span_text: str, start: int, end: int, conf: float) -> None:
        if start < 0 or end > len(text) or start >= end:
            return
        if text[start:end] != span_text:
            span_text = text[start:end]
        candidates.append(Entity(type=etype, text=span_text, start=start, end=end, confidence=conf))

    for m in IP_RE.finditer(text):
        add("ip", m.group(0), m.start(), m.end(), 0.99)
    for m in PORT_RE.finditer(text):
        port = m.group(1)
        try:
            if int(port) > 65535:
                continue
        except ValueError:
            continue
        add("port", port, m.start(1), m.end(1), 0.95)
    for pat in USERNAME_PATTERNS:
        for m in pat.finditer(text):
            name = m.group(1)
            if name.lower() in USER_STOP:
                continue
            add("username", name, m.start(1), m.end(1), 0.9)
    for pat in TIMESTAMP_PATTERNS:
        for m in pat.finditer(text):
            add("timestamp", m.group(0), m.start(), m.end(), 0.95)
    for m in FILE_RE.finditer(text):
        span = m.group(1) if m.lastindex else m.group(0)
        start = m.start(1) if m.lastindex else m.start()
        end = m.end(1) if m.lastindex else m.end()
        if "/" in span or span.lower().endswith(".exe"):
            add("file", span, start, end, 0.8)
    for m in DOMAIN_RE.finditer(text):
        add("domain", m.group(0), m.start(), m.end(), 0.85)
    for m in PROCESS_RE.finditer(text):
        add("process", m.group(1), m.start(1), m.end(1), 0.92)
    for m in OS_RE.finditer(text):
        add("os", m.group(1), m.start(1), m.end(1), 0.85)
    for m in VERSION_RE.finditer(text):
        add("version", m.group(1), m.start(1), m.end(1), 0.88)
    for alias in software_gazetteer():
        if len(alias) < 3:
            continue
        pat = re.compile(rf"(?<![A-Za-z0-9]){re.escape(alias)}(?![A-Za-z0-9])", re.I)
        for m in pat.finditer(text):
            if text[m.end() : m.end() + 1] == "[":
                continue
            if m.start() > 0 and text[m.start() - 1] == ".":
                continue
            add("software", m.group(0), m.start(), m.end(), 0.93)

    candidates.sort(key=lambda e: (e.end - e.start, e.confidence), reverse=True)
    occupied: list[tuple[int, int]] = []
    kept: list[Entity] = []
    for ent in candidates:
        if _overlap(ent.start, ent.end, occupied):
            continue
        occupied.append((ent.start, ent.end))
        kept.append(ent)
    kept.sort(key=lambda e: e.start)
    from cyberlens.log_context import access_ignore_spans, span_ignored

    ignored = access_ignore_spans(text)
    if ignored:
        kept = [
            e
            for e in kept
            if not (
                e.type in {"software", "version", "os"}
                and span_ignored(e.start, e.end, ignored)
            )
        ]
    return kept


def _drop_access_noise(text: str, entities: list[Entity]) -> list[Entity]:
    from cyberlens.log_context import access_ignore_spans, span_ignored

    ignored = access_ignore_spans(text)
    if not ignored:
        return entities
    return [
        e
        for e in entities
        if not (
            e.type in {"software", "version", "os"}
            and span_ignored(e.start, e.end, ignored)
        )
    ]


def extract_entities(text: str, backend: str = "auto", data_dir: Path | None = None) -> list[Entity]:
    """Extract entities using regex, CRF, or auto (CRF if model artifact exists)."""
    root = data_dir or _data_dir()
    use_crf = backend == "crf"
    if backend == "auto":
        use_crf = False  # regex/gazetteer remains default for inference; use --backend crf or eval compare
    if use_crf:
        from cyberlens.t2_ner_crf import extract_entities_crf, model_available

        if model_available(root):
            ents = extract_entities_crf(text, root)
            if ents:
                return _drop_access_noise(text, ents)
    return _drop_access_noise(text, extract_entities_regex(text))


# Software cue for NER-incomplete detection (pipeline)
SOFTWARE_CUE = re.compile(
    r"\b(openssh|apache|httpd|nginx|openssl|sudo|log4j|php|tomcat|redis|bash|samba|"
    r"mysql|wordpress|bind|python|polkit|libssh|vsftpd|kernel)\b",
    re.I,
)
