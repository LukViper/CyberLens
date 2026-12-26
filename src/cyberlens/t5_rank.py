from __future__ import annotations

import math
import re
from collections import Counter

from cyberlens.http_parse import url_decode
from cyberlens.kb import CveRecord, KnowledgeBase
from cyberlens.schema import CveCandidate, EventType, NormalizedEvent

MODEL_VERSION = "t5-bm25-version-v0.4"

_TOKEN = re.compile(r"[a-z0-9]+")

# CVE-specific behaviour that can justify a candidate when the product version is absent.
# A bare process/product mention (e.g. sshd) is not enough.
_BEHAVIOUR: dict[str, tuple[str, ...]] = {
    # CVE-2018-15473 is version-gated only: failed logins do not show the server is enumerable.
    "CVE-2023-38408": ("ssh-agent", "pkcs11", "agent forwarding", "forwardagent"),
    "CVE-2021-41773": ("path traversal", "../", "..\\", "%2e%2e"),
    "CVE-2021-42013": ("path traversal", "../", "..\\", "%2e%2e"),
    "CVE-2014-0160": ("heartbeat", "heartbleed"),
    "CVE-2016-2107": ("padding oracle", "lucky thirteen"),
    "CVE-2021-3156": ("sudoedit", "baron samedit"),
    "CVE-2021-44228": ("${jndi", "jndi:ldap", "jndi:rmi", "jndi:dns"),
    "CVE-2013-2028": ("chunked transfer",),
    "CVE-2021-23017": ("resolver",),
    "CVE-2012-1823": ("cgi query", "?-s", "?-d"),
    "CVE-2019-11043": ("php-fpm", "path_info"),
    "CVE-2016-1240": ("init script",),
    "CVE-2020-1938": ("ajp", "ghostcat"),
    "CVE-2014-6271": ("() {", "shellshock"),
    "CVE-2017-7494": ("sambacry",),
    "CVE-2022-0543": ("lua sandbox",),
    "CVE-2021-4034": ("pkexec", "pwnkit"),
    "CVE-2022-0847": ("dirty pipe",),
    "CVE-2016-5195": ("dirty cow", "dirtycow"),
    "CVE-2012-2122": ("authentication bypass",),
    "CVE-2016-2776": ("dns message",),
    "CVE-2018-10933": ("ssh2_msg_userauth_success",),
    "CVE-2019-8942": ("crop-image", "crop image"),
    "CVE-2021-3177": ("ctypes",),
    "CVE-2011-0762": ("denial of service",),
}

# Component-specific CVEs must show that component, even if a product version is present.
_COMPONENT_REQUIRED = {
    "CVE-2023-38408": ("ssh-agent", "pkcs11", "agent forwarding", "forwardagent"),
}


def _tok(text: str) -> list[str]:
    return _TOKEN.findall(text.lower())


def _parse_ver(v: str | None) -> tuple[int, ...] | None:
    if not v:
        return None
    parts = re.findall(r"\d+", v)
    if not parts:
        return None
    return tuple(int(p) for p in parts[:4])


def _in_range(observed: str | None, cve: CveRecord) -> bool | None:
    ov = _parse_ver(observed)
    if ov is None:
        return None
    if observed in cve.affected_versions:
        return True
    for av in cve.affected_versions:
        pv = _parse_ver(av)
        if pv and ov[: len(pv)] == pv:
            return True
    lo = _parse_ver(cve.version_min)
    hi = _parse_ver(cve.version_max)
    if lo is None and hi is None:
        return None
    if lo and ov < lo:
        return False
    if hi and ov > hi:
        return False
    return True


def _haystack(event: NormalizedEvent) -> str:
    return url_decode(event.raw_text).lower() + " " + event.raw_text.lower()


def behaviour_match(event: NormalizedEvent, cve_id: str) -> bool:
    cues = _BEHAVIOUR.get(cve_id, ())
    if not cues:
        return False
    hay = _haystack(event)
    return any(cue.lower() in hay for cue in cues)


def component_ok(event: NormalizedEvent, cve_id: str) -> bool:
    required = _COMPONENT_REQUIRED.get(cve_id)
    if not required:
        return True
    hay = _haystack(event)
    return any(cue.lower() in hay for cue in required)


def evidence_allows_cve(
    event: NormalizedEvent,
    cve: CveRecord,
    observed_version: str | None,
    *,
    skip_version_gate: bool,
) -> tuple[bool, bool | None]:
    """Return (keep, version_compatible). Product name alone is never enough."""
    if not component_ok(event, cve.cve_id):
        return False, None
    compat = _in_range(observed_version, cve) if observed_version else None
    if observed_version:
        if not skip_version_gate and compat is False:
            return False, False
        return True, compat
    if behaviour_match(event, cve.cve_id):
        return True, None
    return False, None


class BM25:
    def __init__(self, docs: list[list[str]], k1: float = 1.5, b: float = 0.75) -> None:
        self.k1, self.b = k1, b
        self.docs = docs
        self.n = len(docs) or 1
        self.avgdl = sum(len(d) for d in docs) / self.n
        df: Counter[str] = Counter()
        for d in docs:
            df.update(set(d))
        self.idf = {t: math.log((self.n - c + 0.5) / (c + 0.5) + 1) for t, c in df.items()}

    def score(self, query: list[str], doc: list[str]) -> float:
        tf = Counter(doc)
        dl = len(doc) or 1
        s = 0.0
        for term in query:
            if term not in tf:
                continue
            idf = self.idf.get(term, 0.0)
            freq = tf[term]
            s += idf * (freq * (self.k1 + 1)) / (freq + self.k1 * (1 - self.b + self.b * dl / self.avgdl))
        return s


def rank_cves(
    event: NormalizedEvent,
    kb: KnowledgeBase,
    *,
    skip_version_gate: bool = False,
    ranker: str = "auto",
    data_dir=None,
) -> list[CveCandidate]:
    from pathlib import Path

    root = data_dir or Path(__file__).resolve().parents[2] / "data"
    use_ltr = ranker == "ltr"
    if ranker == "auto":
        from cyberlens.t5_rank_ltr import model_available

        use_ltr = model_available(root)

    if use_ltr:
        from cyberlens.t5_rank_ltr import _pairs_for_event, score_features

        pairs = _pairs_for_event(event, kb, skip_version_gate)
        if not pairs:
            return []
        pool_map = {c.cve_id: c for c in kb.cves}
        out: list[CveCandidate] = []
        for cve_id, feats in pairs:
            cve = pool_map.get(cve_id)
            if not cve or not kb.known_cve(cve_id):
                continue
            ltr_score = score_features(feats, root)
            bm25_part = feats[0]
            compat = None
            if feats[1]:
                compat = True
            elif feats[2]:
                compat = False
            reasons = [f"LTR={ltr_score:.3f}", f"BM25={bm25_part:.3f}", f"product={cve.product_id}"]
            if compat is True:
                reasons.append("version_compatible")
            elif compat is None:
                reasons.append("behaviour_or_version_unknown")
            rec = kb.get_cve(cve_id)
            out.append(
                CveCandidate(
                    cve_id=cve_id,
                    score=round(ltr_score, 4),
                    reasons=reasons,
                    severity=cve.severity,
                    description=cve.description,
                    version_compatible=compat,
                    cwe=rec.cwe if rec else cve.cwe,
                    cvss=rec.cvss if rec else cve.cvss,
                )
            )
        out.sort(key=lambda c: c.score, reverse=True)
        return out

    links = [p for p in event.product_links if p.product_id and p.status.value != "unresolved"]
    if not links:
        return []

    pool: list[CveRecord] = []
    seen_ids: set[str] = set()
    for link in links:
        assert link.product_id
        for cve in kb.cves_for_product(link.product_id):
            if cve.cve_id in seen_ids:
                continue
            if not kb.known_cve(cve.cve_id):
                continue
            seen_ids.add(cve.cve_id)
            pool.append(cve)
    if not pool:
        return []

    query = _tok(event.raw_text + " " + event.event_type.value)
    docs = [_tok(c.description + " " + c.product_id + " " + (c.cwe or "")) for c in pool]
    bm25 = BM25(docs)

    version_by_product: dict[str, str] = {}
    for link in links:
        if not link.product_id or not link.version:
            continue
        if link.identity.value == "Observed" or link.product_id not in version_by_product:
            version_by_product[link.product_id] = link.version

    out: list[CveCandidate] = []
    for i, cve in enumerate(pool):
        observed_version = version_by_product.get(cve.product_id)
        keep, compat = evidence_allows_cve(
            event, cve, observed_version, skip_version_gate=skip_version_gate
        )
        if not keep:
            continue
        ir = bm25.score(query, docs[i])
        score = ir
        reasons = [f"BM25={ir:.3f}", f"product={cve.product_id}"]
        if compat is True:
            score += 2.0
            reasons.append("version_compatible")
        elif observed_version is None and behaviour_match(event, cve.cve_id):
            score += 1.0
            reasons.append("behaviour_match")
        elif compat is None:
            score += 0.2
            reasons.append("version_unknown")
        if event.event_type == EventType.PRIVILEGE_ESCALATION and cve.product_id in {
            "sudo",
            "polkit",
            "linux_kernel",
        }:
            score += 0.4
            reasons.append("event_type_prior")
        rec = kb.get_cve(cve.cve_id)
        out.append(
            CveCandidate(
                cve_id=cve.cve_id,
                score=round(score, 4),
                reasons=reasons,
                severity=cve.severity,
                description=cve.description,
                version_compatible=compat,
                cwe=rec.cwe if rec else cve.cwe,
                cvss=rec.cvss if rec else cve.cvss,
            )
        )
    out.sort(key=lambda c: c.score, reverse=True)
    return out
