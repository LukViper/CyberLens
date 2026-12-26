from __future__ import annotations

import re

from cyberlens.kb import KnowledgeBase, Product
from cyberlens.schema import Entity, IdentityStatus, LinkStatus, ProductLink

MODEL_VERSION = "t4-alias-fuzzy-v0.3"

_PROTOCOL_OR_CLIENT = frozenset({"http", "https", "mozilla", "nt", "nikto"})

_INFER_PROCESS = {
    "sshd": "openssh",
    "httpd": "apache_http_server",
    "mysqld": "mysql",
    "smbd": "samba",
}


def _fold(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", s.lower())


def _alias_table(kb: KnowledgeBase) -> list[tuple[str, Product]]:
    rows: list[tuple[str, Product]] = []
    for product in kb.products:
        names = [product.product_id.replace("_", " "), product.name, *product.aliases]
        for raw in names:
            if raw and len(raw) >= 3:
                rows.append((raw, product))
    rows.sort(key=lambda x: len(x[0]), reverse=True)
    return rows


def _nearest_version(mention_start: int, mention_end: int, entities: list[Entity]) -> str | None:
    versions = [e for e in entities if e.type == "version"]
    if not versions:
        return None
    versions.sort(
        key=lambda e: min(abs(e.start - mention_end), abs(mention_start - e.end), abs(e.start - mention_start))
    )
    nearest = versions[0]
    dist = min(abs(nearest.start - mention_end), abs(mention_start - nearest.end))
    if dist > 28:
        return None
    return nearest.text


def _overlaps(start: int, end: int, occupied: list[tuple[int, int]]) -> bool:
    return any(not (end <= s or start >= e) for s, e in occupied)


def link_products(text: str, entities: list[Entity], kb: KnowledgeBase) -> list[ProductLink]:
    from cyberlens.log_context import access_ignore_spans, span_ignored

    ignored = access_ignore_spans(text)
    mentions: list[tuple[str, int, int, IdentityStatus]] = []
    occupied: list[tuple[int, int]] = []

    # Longest alias match in the original text (Observed).
    for alias, _product in _alias_table(kb):
        pat = re.compile(rf"(?<![A-Za-z0-9]){re.escape(alias)}(?![A-Za-z0-9])", re.I)
        for m in pat.finditer(text):
            if _overlaps(m.start(), m.end(), occupied):
                continue
            if span_ignored(m.start(), m.end(), ignored):
                continue
            if m.group(0).lower() in _PROTOCOL_OR_CLIENT:
                continue
            # File extensions such as wp-login.php are not PHP product mentions.
            if m.start() > 0 and text[m.start() - 1] == ".":
                continue
            identity = IdentityStatus.INFERRED if text[m.end() : m.end() + 1] == "[" else IdentityStatus.OBSERVED
            occupied.append((m.start(), m.end()))
            mentions.append((m.group(0), m.start(), m.end(), identity))

    for ent in entities:
        if ent.type == "software" and not _overlaps(ent.start, ent.end, occupied):
            if span_ignored(ent.start, ent.end, ignored):
                continue
            if ent.text.lower() in _PROTOCOL_OR_CLIENT:
                continue
            occupied.append((ent.start, ent.end))
            mentions.append((ent.text, ent.start, ent.end, IdentityStatus.OBSERVED))

    for ent in entities:
        if ent.type != "process":
            continue
        if ent.text.lower() not in _INFER_PROCESS:
            continue
        if _overlaps(ent.start, ent.end, occupied):
            continue
        occupied.append((ent.start, ent.end))
        mentions.append((ent.text, ent.start, ent.end, IdentityStatus.INFERRED))

    links: list[ProductLink] = []
    seen: set[tuple[int, int, str]] = set()
    for mention, start, end, identity in mentions:
        folded = _fold(mention)
        scored: list[tuple[Product, float]] = []
        for product in kb.products:
            names = [product.product_id, product.name, *product.aliases]
            best = 0.0
            for raw in names:
                a = _fold(raw)
                if not a:
                    continue
                if folded == a:
                    best = 1.0
                    break
                if a in folded or folded in a:
                    # "HTTP" must not fuzzy-match "HTTP Server".
                    if folded in _PROTOCOL_OR_CLIENT:
                        continue
                    if min(len(a), len(folded)) >= 4:
                        best = max(best, 0.86)
            scored.append((product, best))
        scored.sort(key=lambda x: x[1], reverse=True)
        top = [(p, s) for p, s in scored if s >= 0.86][:3]
        usable_versions = [
            e for e in entities
            if e.type == "version" and not span_ignored(e.start, e.end, ignored)
        ]
        version = _nearest_version(start, end, usable_versions)
        if not top:
            key = (start, end, "unresolved")
            if key in seen:
                continue
            seen.add(key)
            links.append(
                ProductLink(
                    mention=mention,
                    mention_start=start,
                    mention_end=end,
                    product_id=None,
                    cpe=None,
                    score=0.0,
                    status=LinkStatus.UNRESOLVED,
                    identity=IdentityStatus.UNRESOLVED,
                    version=version,
                )
            )
            continue
        status = (
            LinkStatus.LINKED
            if (len(top) == 1 or top[0][1] - top[1][1] >= 0.08)
            else LinkStatus.AMBIGUOUS
        )
        keep = top[:1] if status == LinkStatus.LINKED else top[:2]
        for product, sc in keep:
            key = (start, end, product.product_id)
            if key in seen:
                continue
            seen.add(key)
            links.append(
                ProductLink(
                    mention=mention,
                    mention_start=start,
                    mention_end=end,
                    product_id=product.product_id,
                    cpe=product.cpe,
                    score=round(sc, 3),
                    status=status,
                    identity=identity,
                    version=version,
                )
            )
    return links
