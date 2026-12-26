from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

from cyberlens.log_context import parse_timestamp
from cyberlens.schema import AttackHit, CorrelationAlert, Finding, FindingStatus, NormalizedEvent

MODEL_VERSION = "dns-stats-v0.1"
WINDOW = timedelta(minutes=5)
BURST_UNIQUE = 8
LONG_LABEL = 24
HIGH_ENTROPY = 3.7

_DNS = re.compile(
    r"query\[(?P<qtype>[A-Z0-9]+)\]\s+(?P<name>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})",
    re.I,
)


@dataclass
class DnsQuery:
    qtype: str
    name: str
    client: str
    parent: str
    labels: list[str]


def parse_dns(line: str) -> DnsQuery | None:
    m = _DNS.search(line)
    if not m:
        return None
    name = m.group("name").rstrip(".").lower()
    labels = [p for p in name.split(".") if p]
    parent = ".".join(labels[-2:]) if len(labels) >= 2 else name
    return DnsQuery(
        qtype=m.group("qtype").upper(),
        name=name,
        client=m.group("ip"),
        parent=parent,
        labels=labels,
    )


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _payload_labels(query: DnsQuery) -> list[str]:
    if len(query.labels) <= 2:
        return query.labels[:1]
    return query.labels[:-2]


def looks_like_tunnel_label(query: DnsQuery) -> tuple[bool, str]:
    payload = _payload_labels(query)
    if not payload:
        return False, ""
    longest = max(payload, key=len)
    entropy = shannon_entropy(longest)
    digits = sum(ch.isdigit() for ch in longest)
    mixed = digits >= 3 and any(ch.isalpha() for ch in longest)
    long_random = len(longest) >= LONG_LABEL and entropy >= HIGH_ENTROPY
    txt_long = query.qtype in {"TXT", "NULL", "CNAME"} and len(longest) >= 20 and entropy >= 3.4
    if long_random or (txt_long and mixed):
        return True, longest
    return False, longest


def detect_dns_line(line: str) -> list[AttackHit]:
    query = parse_dns(line)
    if query is None:
        return []
    suspicious, evidence = looks_like_tunnel_label(query)
    if not suspicious:
        return []
    return [
        AttackHit(
            kind="dns_tunnel",
            field="dns",
            evidence=evidence[:180],
            decoded=query.name,
            pattern="long-high-entropy-subdomain",
            confidence=0.9,
        )
    ]


def correlate_dns(
    events: list[NormalizedEvent],
    findings: list[Finding],
) -> list[CorrelationAlert]:
    rows: dict[tuple[str, str], list[tuple[NormalizedEvent, Finding, DnsQuery, datetime | None]]] = defaultdict(list)
    for event, finding in zip(events, findings):
        query = parse_dns(event.raw_text)
        if query is None:
            continue
        ts, _ = parse_timestamp(event.raw_text)
        rows[(query.client, query.parent)].append((event, finding, query, ts))

    alerts: list[CorrelationAlert] = []
    for (client, parent), items in rows.items():
        items.sort(key=lambda row: row[3] or datetime.min)
        window: list[tuple[NormalizedEvent, Finding, DnsQuery, datetime | None]] = []
        for item in items:
            if window and item[3] and window[0][3] and (item[3] - window[0][3]) > WINDOW:
                alerts.extend(_burst_alert(client, parent, window))
                window = []
            window.append(item)
        if window:
            alerts.extend(_burst_alert(client, parent, window))

    flagged = {eid for alert in alerts for eid in alert.event_ids}
    for event, finding in zip(events, findings):
        if event.event_id in flagged and finding.status == FindingStatus.INSUFFICIENT:
            finding.status = FindingStatus.ALERT
            finding.explanation = finding.explanation.replace(
                "Finding status: insufficient",
                "Finding status: alert",
            )
    return alerts


def _burst_alert(client: str, parent: str, window) -> list[CorrelationAlert]:
    names = {q.name for _, _, q, _ in window}
    txt = sum(1 for _, _, q, _ in window if q.qtype in {"TXT", "NULL"})
    longish = sum(1 for _, _, q, _ in window if looks_like_tunnel_label(q)[0])
    if len(names) < BURST_UNIQUE and not (txt >= BURST_UNIQUE and longish >= 3):
        return []
    if longish == 0 and txt < BURST_UNIQUE:
        return []
    times = [parse_timestamp(e.raw_text)[1] or "" for e, _, _, _ in window]
    times = [t for t in times if t]
    summary = (
        f"DNS tunnelling: {len(names)} distinct queries for {parent} from {client} "
        f"within 5 minutes ({txt} TXT/NULL, {longish} high-entropy labels)"
    )
    return [
        CorrelationAlert(
            kind="dns_tunnel",
            source_ip=client,
            window_start=times[0] if times else "",
            window_end=times[-1] if times else "",
            event_ids=[e.event_id for e, _, _, _ in window],
            count=len(window),
            summary=summary,
        )
    ]
