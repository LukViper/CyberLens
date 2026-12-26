from __future__ import annotations

import re

from cyberlens.schema import (
    Confidence,
    CveCandidate,
    Finding,
    FindingStatus,
    NormalizedEvent,
)

MODEL_VERSION = "t6-template-v0.3"

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)


def confidence_for(event: NormalizedEvent, ranked: list[CveCandidate]) -> Confidence:
    if event.attacks and not ranked:
        return Confidence.HIGH
    linked = [p for p in event.product_links if p.product_id]
    if not linked or not ranked:
        return Confidence.INSUFFICIENT
    inferred_only = all(p.identity.value == "Inferred" for p in linked)
    if inferred_only:
        return Confidence.LOW
    version_ok = ranked[0].version_compatible
    observed_with_version = any(
        p.identity.value == "Observed" and p.version for p in linked
    )
    if version_ok is True and observed_with_version and event.event_type_confidence >= 0.55:
        return Confidence.HIGH
    if version_ok is True and observed_with_version:
        return Confidence.MEDIUM
    return Confidence.LOW


def finding_status(confidence: Confidence, n_cves: int, n_attacks: int = 0) -> FindingStatus:
    if n_attacks and n_cves == 0:
        return FindingStatus.ALERT
    if n_cves == 0 or confidence == Confidence.INSUFFICIENT:
        return FindingStatus.INSUFFICIENT
    if confidence == Confidence.HIGH:
        return FindingStatus.CONFIRMED
    return FindingStatus.CANDIDATE


def explain(event: NormalizedEvent, finding: Finding) -> str:
    spans = [f"{e.type}={e.text} [{e.start}:{e.end}]" for e in event.entities[:10]]
    links = []
    for p in event.product_links:
        links.append(
            f"{p.mention} → {p.product_id or 'NONE'} "
            f"({p.status.value}, {p.identity.value}, cpe={p.cpe or 'n/a'}, ver={p.version or 'NULL'})"
        )
    attack_bits = [
        f"{a.kind} in {a.field}: {a.evidence!r}" for a in (finding.attacks or event.attacks)
    ]
    ranked_bits = []
    for c in finding.candidate_cves[:5]:
        ranked_bits.append(f"{c.cve_id} (score={c.score}, severity={c.severity})")
    top = finding.candidate_cves[0] if finding.candidate_cves else None
    top_line = (
        f"{top.cve_id} (score={top.score}, severity={top.severity}, cwe={top.cwe})"
        if top
        else "no candidate"
    )
    return (
        "================================================\n"
        "CYBERLENS FINDING\n"
        "================================================\n"
        f"Normalized event type: {event.event_type.value} "
        f"({event.event_type_confidence:.2f})\n"
        f"Evidence span: {event.raw_text!r}\n"
        f"Entities: {'; '.join(spans) or 'Entity extraction incomplete'}\n"
        f"Product link: {'; '.join(links) or 'Product identity unresolved'}\n"
        f"Attack alerts: {'; '.join(attack_bits) or 'none'}\n"
        f"Candidate CVEs: {'; '.join(ranked_bits) or 'none (no KB match)'}\n"
        f"Top candidate: {top_line}\n"
        f"Finding status: {finding.status.value} (potential CVE is not confirmation)\n"
        f"Confidence: {finding.confidence.value} (this is not CVSS/severity)\n"
        f"KB / model versions: kb={finding.kb_version} models={finding.model_versions}\n"
        "Explanation uses only extracted spans and local KB fields; no extra facts were added.\n"
        "================================================"
    )


def attach_explanation(event: NormalizedEvent, finding: Finding) -> Finding:
    finding.explanation = explain(event, finding)
    finding.evidence_spans = [
        {"type": e.type, "text": e.text, "start": e.start, "end": e.end}
        for e in event.entities
    ]
    finding.support_events = [event.event_id]
    finding.linked_products = [
        p.to_dict() for p in event.product_links if p.product_id
    ]
    finding.attacks = list(event.attacks)
    return finding


def unsupported_claims(explanation: str, allowed_cves: set[str], allowed_versions: set[str]) -> list[str]:
    """D5-style faithfulness check: CVE IDs and versions must already be known."""
    bad: list[str] = []
    for m in _CVE_RE.finditer(explanation):
        cid = m.group(0).upper()
        if cid not in allowed_cves:
            bad.append(cid)
    # Versions like 2.4.49 already in explanation via slots; ignore if present in allowed set or absent.
    for m in re.finditer(r"\b\d+\.\d+(?:\.\d+)*[a-zA-Z]?\b", explanation):
        ver = m.group(0)
        if ver in {"0.0", "0.1", "0.2"}:
            continue
        if allowed_versions and ver not in allowed_versions:
            # Model version strings (v0.2) sneak in; skip dotted model tags
            if ver.startswith("0."):
                continue
            bad.append(ver)
    return bad
