from __future__ import annotations

from cyberlens.patterns import PRODUCT_VERSION_RE
from cyberlens.schema import Entity

MODEL_VERSION = "t3-version-slot-v0.3"

_NAME_STOP = frozenset(
    {
        "port", "pid", "uid", "id", "from", "to", "for", "user", "tty", "pwd",
        "dst", "src", "http", "https", "mozilla", "curl", "nikto",
    }
)


def product_version_pairs(entities: list[Entity]) -> list[tuple[str, str | None]]:
    """Bind each software mention to the nearest version (or None)."""
    versions = [e for e in entities if e.type == "version"]
    pairs: list[tuple[str, str | None]] = []
    for ent in entities:
        if ent.type != "software":
            continue
        nearest: Entity | None = None
        best = 10**9
        for ver in versions:
            dist = min(abs(ver.start - ent.end), abs(ent.start - ver.end))
            if dist < best:
                best = dist
                nearest = ver
        if nearest is not None and best <= 24:
            pairs.append((ent.text, nearest.text))
        else:
            pairs.append((ent.text, None))
    return pairs


def extract_product_version_slots(text: str, entities: list[Entity]) -> list[Entity]:
    """Add software+version slots when a name is adjacent to a version."""
    extra: list[Entity] = []
    for m in PRODUCT_VERSION_RE.finditer(text):
        name, ver = m.group("name"), m.group("ver")
        if name.lower() in _NAME_STOP:
            continue
        from cyberlens.log_context import access_ignore_spans, span_ignored

        if span_ignored(m.start("name"), m.end("ver"), access_ignore_spans(text)):
            continue
        extra.append(
            Entity(
                type="software",
                text=name,
                start=m.start("name"),
                end=m.end("name"),
                confidence=0.8,
            )
        )
        extra.append(
            Entity(
                type="version",
                text=ver,
                start=m.start("ver"),
                end=m.end("ver"),
                confidence=0.9,
            )
        )
    existing = {(e.type, e.start, e.end) for e in entities}
    occupied = [(e.start, e.end) for e in entities]
    out = list(entities)
    for e in extra:
        key = (e.type, e.start, e.end)
        if key in existing:
            continue
        if any(not (e.end <= s or e.start >= t) for s, t in occupied):
            continue
        out.append(e)
        existing.add(key)
        occupied.append((e.start, e.end))
    out.sort(key=lambda e: e.start)
    return out
