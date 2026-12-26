from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime
from pathlib import Path

from cyberlens import (
    attack_detect,
    baseline,
    correlate,
    dns_detect,
    host_detect,
    sigma_engine,
    t1_normalize,
    t2_ner,
    t3_slots,
    t4_link,
    t5_rank,
    t6_explain,
)
from cyberlens.audit_parse import join_audit_lines
from cyberlens.log_context import access_ignore_spans, parse_log_context, span_ignored
from cyberlens.kb import KnowledgeBase, KnowledgeBaseError
from cyberlens.options import PipelineOptions
from cyberlens.preprocess import split_lines
from cyberlens.schema import (
    AnalysisResult,
    EventType,
    Finding,
    FindingStatus,
    NormalizedEvent,
)
from cyberlens.t1_normalize import seed_classifier
from cyberlens.t6_explain import finding_status


def _seed_t1(data_dir: Path) -> None:
    path = data_dir / "datasets" / "d1_normalization.jsonl"
    if not path.exists():
        return
    texts: list[str] = []
    labels: list[EventType] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if row.get("source") == "real" or row.get("split") == "validation":
            continue
        if row.get("split") not in (None, "train", "dev"):
            continue
        texts.append(row["text"])
        labels.append(EventType(row["event_type"]))
    if texts:
        seed_classifier(texts, labels)


def _t2_version(options: PipelineOptions, data_dir: Path) -> str:
    if options.ner_backend == "crf":
        from cyberlens.t2_ner_crf import MODEL_VERSION as CRF_VER
        from cyberlens.t2_ner_crf import model_available

        if model_available(data_dir):
            return CRF_VER
    return t2_ner.MODEL_VERSION


def _t5_version(options: PipelineOptions, data_dir: Path) -> str:
    if options.ranker == "bm25":
        return t5_rank.MODEL_VERSION
    from cyberlens.t5_rank_ltr import MODEL_VERSION as LTR_VER
    from cyberlens.t5_rank_ltr import model_available

    if options.ranker == "ltr" or (options.ranker == "auto" and model_available(data_dir)):
        return LTR_VER
    return t5_rank.MODEL_VERSION


def _parse_baseline_until(value: str | None) -> datetime | None:
    if not value:
        return None
    text = value.strip().replace("T", " ")
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    raise ValueError(f"baseline_until must be YYYY-MM-DD[ HH:MM[:SS]], got {value!r}")


def _baseline_training_events(
    events: list[NormalizedEvent],
    rule_hits: list[list],
    cutoff: datetime | None,
) -> list[NormalizedEvent]:
    """Keep pre-attack, rule-clean lines out of the attack-contaminated fit set."""
    trained: list[NormalizedEvent] = []
    for event, hits in zip(events, rule_hits):
        if hits:
            continue
        ts = parse_log_context(event.raw_text).timestamp
        if cutoff is not None and ts is not None and ts >= cutoff:
            continue
        trained.append(event)
    return trained


def _has_software_cue(line: str) -> bool:
    ignored = access_ignore_spans(line)
    for match in t2_ner.SOFTWARE_CUE.finditer(line):
        if not span_ignored(match.start(), match.end(), ignored):
            return True
    return False


def analyze_text(
    text: str,
    kb: KnowledgeBase | None = None,
    data_dir: Path | None = None,
    options: PipelineOptions | None = None,
) -> AnalysisResult:
    root = data_dir or Path(__file__).resolve().parents[2] / "data"
    opts = options or PipelineOptions()
    _seed_t1(root)
    kb_unavailable = False
    if kb is None:
        try:
            kb = KnowledgeBase(root)
        except KnowledgeBaseError:
            kb_unavailable = True
            kb = None  # type: ignore[assignment]

    warnings: list[str] = []
    if kb_unavailable:
        warnings.append("Vulnerability intelligence unavailable")

    model_versions = {
        "t1": t1_normalize.MODEL_VERSION,
        "t2": _t2_version(opts, root),
        "t3": t3_slots.MODEL_VERSION,
        "t4": t4_link.MODEL_VERSION,
        "t5": _t5_version(opts, root),
        "t6": t6_explain.MODEL_VERSION,
        "attack": attack_detect.MODEL_VERSION,
        "corr": correlate.MODEL_VERSION,
        "host": host_detect.MODEL_VERSION,
        "dns": dns_detect.MODEL_VERSION,
        "baseline": baseline.MODEL_VERSION,
        "sigma": sigma_engine.MODEL_VERSION,
    }
    digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()

    events: list[NormalizedEvent] = []
    findings: list[Finding] = []
    lines = split_lines(text)
    if not lines:
        warnings.append("No input lines")

    kb_version = kb.version if kb else "kb-unavailable"
    joined_audit = join_audit_lines(lines)
    sigma_rules = sigma_engine.load_rules(root)

    for idx, line in enumerate(lines):
        if opts.skip_t1:
            etype, econf = EventType.UNRESOLVED, 0.0
        else:
            etype, econf = t1_normalize.normalize_event(line)
        ents = t2_ner.extract_entities(line, backend=opts.ner_backend, data_dir=root)
        ents = t3_slots.extract_product_version_slots(line, ents)
        links = [] if opts.skip_linking or kb is None else t4_link.link_products(line, ents, kb)
        ctx = parse_log_context(line)
        event = NormalizedEvent(
            event_id=str(uuid.uuid4())[:8],
            raw_text=line,
            event_type=etype,
            event_type_confidence=round(econf, 3),
            entities=ents,
            product_links=links,
            attacks=[],
            model_versions=model_versions,
            source_ip=ctx.source_ip,
            timestamp=ctx.timestamp_text,
        )
        events.append(event)

    commands = {
        events[idx].event_id: joined.command
        for idx, joined in joined_audit.items()
        if joined.command
    }
    # First pass: signature/context rules. These hits must not train the baseline.
    rule_hits: list[list] = []
    for idx, event in enumerate(events):
        joined = joined_audit.get(idx)
        hits = attack_detect.detect_attacks(event.raw_text)
        hits.extend(host_detect.detect_host(event.raw_text, joined))
        hits.extend(dns_detect.detect_dns_line(event.raw_text))
        hits.extend(sigma_engine.detect_sigma(event.raw_text, sigma_rules, joined))
        rule_hits.append(hits)

    cutoff = _parse_baseline_until(opts.baseline_until)
    host_baseline = baseline.fit_baseline(
        _baseline_training_events(events, rule_hits, cutoff),
        commands,
    )

    for idx, event in enumerate(events):
        line = event.raw_text
        joined = joined_audit.get(idx)
        attacks = list(rule_hits[idx])
        attacks.extend(
            baseline.score_event(
                event,
                host_baseline,
                joined.command if joined else None,
            )
        )
        event.attacks = _dedupe_hits(attacks)

        ranked = []
        if kb is not None and not kb_unavailable:
            ranked = t5_rank.rank_cves(
                event,
                kb,
                skip_version_gate=opts.skip_version_gate,
                ranker=opts.ranker,
                data_dir=root,
            )
            ranked = [c for c in ranked if kb.known_cve(c.cve_id)]
        conf = t6_explain.confidence_for(event, ranked)
        status = finding_status(conf, len(ranked), n_attacks=len(event.attacks))
        selected = ranked[0].cve_id if ranked and status not in {
            FindingStatus.INSUFFICIENT,
            FindingStatus.ALERT,
        } else None
        finding = Finding(
            finding_id=f"F-{event.event_id}",
            event_id=event.event_id,
            candidate_cves=ranked,
            selected_candidate=selected,
            confidence=conf,
            explanation="",
            evidence_spans=[],
            kb_version=kb_version,
            model_versions=model_versions,
            status=status,
            support_events=[event.event_id],
            attacks=list(event.attacks),
        )
        finding = t6_explain.attach_explanation(event, finding)
        findings.append(finding)

        eid = event.event_id
        ents = event.entities
        links = event.product_links
        etype = event.event_type
        if etype == EventType.UNRESOLVED:
            warnings.append(f"{eid}: Event type unresolved")
        if _has_software_cue(line) and not any(e.type in {"software", "version"} for e in ents):
            warnings.append(f"{eid}: Entity extraction incomplete")
        if not any(p.product_id for p in links) and (
            _has_software_cue(line) or any(e.type == "software" for e in ents)
        ):
            warnings.append(f"{eid}: Product identity unresolved")
        if event.attacks:
            kinds = ", ".join(sorted({a.kind for a in event.attacks}))
            warnings.append(f"{eid}: Attack pattern detected ({kinds})")
        if not ranked and not event.attacks and not kb_unavailable:
            warnings.append(f"{eid}: Unable to establish a reliable finding")

    correlations = correlate.correlate(events, findings)
    for alert in correlations:
        warnings.append(f"Correlation {alert.kind} from {alert.source_ip}: {alert.summary}")

    return AnalysisResult(
        events=events,
        findings=findings,
        kb_version=kb_version,
        model_versions=model_versions,
        input_sha256=digest,
        warnings=warnings,
        correlations=correlations,
    )


def _dedupe_hits(hits):
    seen = set()
    out = []
    for hit in hits:
        key = (hit.kind, hit.field, hit.evidence.lower())
        if key in seen:
            continue
        seen.add(key)
        out.append(hit)
    return out


def analyze_file(
    path: Path,
    data_dir: Path | None = None,
    options: PipelineOptions | None = None,
) -> AnalysisResult:
    return analyze_text(
        path.read_text(encoding="utf-8", errors="replace"),
        data_dir=data_dir,
        options=options,
    )
