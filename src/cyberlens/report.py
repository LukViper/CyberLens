from __future__ import annotations

import html
import re
from collections import Counter, defaultdict
from pathlib import Path

from cyberlens.correlate import _SCANNER_UA, _SENSITIVE_PATH
from cyberlens.host_detect import is_routine_sudo
from cyberlens.log_context import parse_log_context
from cyberlens.redact import mask_secrets
from cyberlens.schema import AnalysisResult, Entity, Finding, FindingStatus, NormalizedEvent

_IP_OR_NUM = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b\d+\b")
_FOR_USER = re.compile(r"\bfor \S+ from\b", re.I)
_PATH_ID = re.compile(r"\d+")


def _mark_entities_safe(text: str, entities: list[Entity]) -> str:
    cuts = sorted({0, len(text), *[e.start for e in entities], *[e.end for e in entities]})
    by_start = {e.start: e for e in entities}
    parts: list[str] = []
    for a, b in zip(cuts, cuts[1:]):
        piece = html.escape(mask_secrets(text[a:b]))
        ent = by_start.get(a)
        if ent is not None and ent.end == b:
            parts.append(f'<mark title="{html.escape(ent.type)}">{piece}</mark>')
        else:
            parts.append(piece)
    return "".join(parts)


def event_is_benign(
    event: NormalizedEvent,
    finding: Finding,
    correlated_ids: set[str],
) -> bool:
    if event.event_id in correlated_ids:
        return False
    if event.attacks or finding.candidate_cves:
        return False
    if finding.status in {FindingStatus.ALERT, FindingStatus.CANDIDATE, FindingStatus.CONFIRMED}:
        return False
    if event.event_type.value == "AUTHENTICATION_FAILURE":
        return False
    if event.event_type.value == "PRIVILEGE_ESCALATION" and not is_routine_sudo(event.raw_text):
        return False
    if mask_secrets(event.raw_text) != event.raw_text:
        return False
    return True


def correlated_event_ids(result: AnalysisResult) -> set[str]:
    return {eid for alert in result.correlations for eid in alert.event_ids}


def group_key(event: NormalizedEvent, finding: Finding) -> tuple:
    ctx = parse_log_context(event.raw_text)
    path = (ctx.http_path or "").split("?", 1)[0]
    attacks = tuple(sorted({a.kind for a in event.attacks}))
    products = tuple(sorted({p.product_id or p.mention for p in event.product_links}))
    if path:
        ua = ctx.user_agent or ""
        if _SCANNER_UA.search(ua) or _SENSITIVE_PATH.search(path):
            template = f"path-enum:{ctx.source_ip or ''}"
        elif attacks:
            # Keep distinct payloads visible; UNION-with-comments and SLEEP share a path.
            template = ctx.http_path or path
        else:
            template = _PATH_ID.sub("#", path)
    else:
        template = _FOR_USER.sub("for # from", _IP_OR_NUM.sub("#", event.raw_text))
    return (
        event.event_type.value,
        finding.status.value,
        attacks,
        products,
        finding.selected_candidate,
        template,
    )


def grouped_events(
    result: AnalysisResult,
    *,
    include_benign: bool = False,
) -> list[list[tuple[NormalizedEvent, Finding]]]:
    corr_ids = correlated_event_ids(result)
    buckets: dict[tuple, list[tuple[NormalizedEvent, Finding]]] = defaultdict(list)
    order: list[tuple] = []
    for event, finding in zip(result.events, result.findings):
        if not include_benign and event_is_benign(event, finding, corr_ids):
            continue
        key = group_key(event, finding)
        if key not in buckets:
            order.append(key)
        buckets[key].append((event, finding))
    return [buckets[key] for key in order]


def report_summary(result: AnalysisResult) -> dict[str, int]:
    corr_ids = correlated_event_ids(result)
    status = Counter(f.status.value for f in result.findings)
    types = Counter(e.event_type.value for e in result.events)
    attacks = sum(1 for e in result.events if e.attacks)
    benign = sum(
        1
        for event, finding in zip(result.events, result.findings)
        if event_is_benign(event, finding, corr_ids)
    )
    secrets = sum(1 for e in result.events if mask_secrets(e.raw_text) != e.raw_text)
    return {
        "lines": len(result.events),
        "alerts": status.get("alert", 0),
        "candidates": status.get("candidate", 0) + status.get("confirmed", 0),
        "insufficient": status.get("insufficient", 0),
        "attack_lines": attacks,
        "correlations": len(result.correlations),
        "benign_hidden": benign,
        "secrets_masked": secrets,
        "unresolved": types.get("UNRESOLVED", 0),
    }


def _summary_html(result: AnalysisResult, source_name: str) -> str:
    s = report_summary(result)
    items = "".join(
        f"<li><strong>{html.escape(k.replace('_', ' '))}</strong>: {v}</li>"
        for k, v in s.items()
    )
    corr = "".join(
        f"<li><strong>{html.escape(c.kind)}</strong> from {html.escape(c.source_ip)}: "
        f"{html.escape(c.summary)}</li>"
        for c in result.correlations
    ) or "<li>none</li>"
    return f"""  <p>Source: {html.escape(source_name)} · sha256={html.escape(result.input_sha256[:16])}…
     · KB {html.escape(result.kb_version)} · models {html.escape(str(result.model_versions))}</p>
  <h2>Summary</h2>
  <ul>{items}</ul>
  <h2>Correlated activity</h2>
  <ul>{corr}</ul>
"""


def _event_section(event: NormalizedEvent, finding: Finding, count: int) -> str:
    ents = _mark_entities_safe(event.raw_text, event.entities)
    extra = f" · grouped ×{count}" if count > 1 else ""
    cves = "".join(
        f"<li><code>{html.escape(c.cve_id)}</code> score={c.score} "
        f"sev={html.escape(c.severity or '')} "
        f"{html.escape(', '.join(c.reasons))}</li>"
        for c in finding.candidate_cves[:8]
    ) or "<li>none</li>"
    links = "".join(
        f"<li>{html.escape(p.mention)} → <code>{html.escape(p.product_id or 'NONE')}</code> "
        f"({html.escape(p.status.value)}, {html.escape(p.identity.value)}, ver={html.escape(p.version or 'NULL')})</li>"
        for p in event.product_links
    ) or "<li>Product identity unresolved</li>"
    attacks = "".join(
        f"<li><strong>{html.escape(a.kind)}</strong> in {html.escape(a.field)}: "
        f"<code>{html.escape(mask_secrets(a.evidence))}</code></li>"
        for a in event.attacks
    ) or "<li>none</li>"
    return f"""
<section>
  <h2>[{html.escape(event.event_id)}] {html.escape(event.event_type.value)}
      <small>conf={event.event_type_confidence:.2f} · finding={html.escape(finding.status.value)} ·
      {html.escape(finding.confidence.value)}{extra}</small></h2>
  <p class="evidence">{ents}</p>
  <h3>Attack alerts</h3>
  <ul>{attacks}</ul>
  <h3>Links</h3>
  <ul>{links}</ul>
  <h3>Candidate CVEs (local KB only)</h3>
  <ul>{cves}</ul>
  <pre>{html.escape(mask_secrets(finding.explanation))}</pre>
</section>
"""


def render_html_fragment(
    result: AnalysisResult,
    source_name: str = "input",
    *,
    include_benign: bool = False,
) -> str:
    groups = grouped_events(result, include_benign=include_benign)
    rows = [_event_section(group[0][0], group[0][1], len(group)) for group in groups]
    hidden = report_summary(result)["benign_hidden"]
    note = (
        f"<p>{hidden} benign lines hidden. Re-run with benign lines included to inspect them.</p>"
        if hidden and not include_benign
        else ""
    )
    warnings = "".join(
        f"<li>{html.escape(mask_secrets(w))}</li>"
        for w in result.warnings
        if "Unable to establish a reliable finding" not in w
        and "Product identity unresolved" not in w
        and "Event type unresolved" not in w
    )
    return f"""{_summary_html(result, source_name)}
  {note}
  {''.join(rows) or '<p>No alert or candidate findings.</p>'}
  <h2>Warnings</h2>
  <ul>{warnings or '<li>none</li>'}</ul>"""


def render_html(
    result: AnalysisResult,
    source_name: str = "input",
    *,
    include_benign: bool = False,
) -> str:
    fragment = render_html_fragment(result, source_name, include_benign=include_benign)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <title>CyberLens report — {html.escape(source_name)}</title>
  <style>
    body {{ font-family: ui-sans-serif, system-ui, sans-serif; margin: 2rem; background: #0f1419; color: #e7ecf3; }}
    mark {{ background: #f5c54255; color: inherit; padding: 0 .15em; border-radius: 3px; }}
    h1,h2,h3 {{ color: #8bd3ff; }}
    small {{ color: #9aa7b5; font-weight: 400; }}
    .evidence {{ font-family: ui-monospace, monospace; background: #1b232c; padding: 1rem; border-radius: 8px; }}
    pre {{ white-space: pre-wrap; background: #1b232c; padding: 1rem; border-radius: 8px; }}
    section {{ border-bottom: 1px solid #2a3542; padding-bottom: 1.5rem; }}
    code {{ color: #9dffb0; }}
  </style>
</head>
<body>
  <h1>CyberLens</h1>
{fragment}
</body>
</html>
"""


def write_html(
    result: AnalysisResult,
    path: Path,
    source_name: str = "input",
    *,
    include_benign: bool = False,
) -> None:
    path.write_text(
        render_html(result, source_name, include_benign=include_benign),
        encoding="utf-8",
    )
