from __future__ import annotations

import re
from collections import defaultdict
from datetime import timedelta

from cyberlens.log_context import parse_log_context
from cyberlens.schema import CorrelationAlert, EventType, Finding, FindingStatus, NormalizedEvent

MODEL_VERSION = "corr-window-v0.1"
WINDOW = timedelta(minutes=10)
BRUTE_FORCE_MIN = 5
PORT_SCAN_MIN = 5
ENUM_MIN = 5

_ID_PATH = re.compile(r"^(?P<prefix>.*?/)(?P<id>\d+)(?P<suffix>/.*)?$")
_SCANNER_UA = re.compile(r"(?i)\b(nikto|nmap|masscan|sqlmap|dirbuster|gobuster|wfuzz)\b")
_SENSITIVE_PATH = re.compile(
    r"(?i)(/admin|/phpmyadmin|/\.env|/\.git|/backup|/wp-login|/server-status|/config\.php)"
)


def _in_window(times: list, start, end) -> bool:
    if start is None or end is None:
        return True
    return (end - start) <= WINDOW


def correlate(events: list[NormalizedEvent], findings: list[Finding]) -> list[CorrelationAlert]:
    by_ip: dict[str, list[tuple[NormalizedEvent, Finding]]] = defaultdict(list)
    contexts = []
    for event, finding in zip(events, findings):
        ctx = parse_log_context(event.raw_text)
        contexts.append(ctx)
        event.source_ip = ctx.source_ip
        event.timestamp = ctx.timestamp_text
        if ctx.source_ip:
            by_ip[ctx.source_ip].append((event, finding))

    alerts: list[CorrelationAlert] = []
    for ip, rows in by_ip.items():
        alerts.extend(_brute_force(ip, rows))
        alerts.extend(_port_scan(ip, rows))
        alerts.extend(_id_enumeration(ip, rows))
        alerts.extend(_path_enumeration(ip, rows))

    flagged = {eid for alert in alerts for eid in alert.event_ids}
    for event, finding in zip(events, findings):
        if event.event_id in flagged and finding.status == FindingStatus.INSUFFICIENT:
            finding.status = FindingStatus.ALERT
            finding.explanation = finding.explanation.replace(
                "Finding status: insufficient",
                "Finding status: alert",
            )
    return alerts


def _sorted(rows: list[tuple[NormalizedEvent, Finding]]):
    def key(item):
        ctx = parse_log_context(item[0].raw_text)
        return ctx.timestamp or item[0].event_id

    return sorted(rows, key=key)


def _window_slices(rows, predicate):
    ordered = _sorted(rows)
    current: list[tuple[NormalizedEvent, Finding]] = []
    slices = []
    for row in ordered:
        if not predicate(row[0]):
            continue
        ctx = parse_log_context(row[0].raw_text)
        if current:
            first = parse_log_context(current[0][0].raw_text).timestamp
            if ctx.timestamp and first and (ctx.timestamp - first) > WINDOW:
                slices.append(current)
                current = []
        current.append(row)
    if current:
        slices.append(current)
    return slices


def _alert(kind: str, ip: str, rows, summary: str) -> CorrelationAlert:
    times = [parse_log_context(e.raw_text).timestamp_text for e, _ in rows]
    times = [t for t in times if t]
    return CorrelationAlert(
        kind=kind,
        source_ip=ip,
        window_start=times[0] if times else "",
        window_end=times[-1] if times else "",
        event_ids=[e.event_id for e, _ in rows],
        count=len(rows),
        summary=summary,
    )


def _brute_force(ip: str, rows) -> list[CorrelationAlert]:
    out = []
    for sl in _window_slices(rows, lambda e: e.event_type == EventType.AUTHENTICATION_FAILURE):
        if len(sl) < BRUTE_FORCE_MIN:
            continue
        users = sorted(
            {
                ent.text
                for event, _ in sl
                for ent in event.entities
                if ent.type == "username"
            }
        )
        success = [
            e
            for e, _ in rows
            if e.event_type == EventType.AUTHENTICATION_SUCCESS
        ]
        extra = ""
        if success:
            extra = f"; followed by {len(success)} successful login(s) from the same IP"
        summary = (
            f"Brute-force login: {len(sl)} authentication failures from {ip}"
            f"{' against users ' + ', '.join(users[:8]) if users else ''}{extra}"
        )
        involved = list(sl)
        # Include the later success from the same IP if it falls inside the window.
        if success:
            last_fail = parse_log_context(sl[-1][0].raw_text).timestamp
            for event, finding in rows:
                if event.event_type != EventType.AUTHENTICATION_SUCCESS:
                    continue
                ts = parse_log_context(event.raw_text).timestamp
                if last_fail and ts and timedelta(0) <= (ts - last_fail) <= WINDOW:
                    involved.append((event, finding))
        out.append(_alert("brute_force", ip, involved, summary))
    return out


def _port_scan(ip: str, rows) -> list[CorrelationAlert]:
    def is_drop(event: NormalizedEvent) -> bool:
        ctx = parse_log_context(event.raw_text)
        return ctx.dest_port is not None and "DROP" in event.raw_text.upper()

    out = []
    for sl in _window_slices(rows, is_drop):
        ports = {
            parse_log_context(event.raw_text).dest_port
            for event, _ in sl
            if parse_log_context(event.raw_text).dest_port is not None
        }
        if len(ports) < PORT_SCAN_MIN:
            continue
        summary = (
            f"Port scan: {ip} probed {len(ports)} destination ports "
            f"({', '.join(str(p) for p in sorted(ports)[:12])})"
        )
        out.append(_alert("port_scan", ip, sl, summary))
    return out


def _id_enumeration(ip: str, rows) -> list[CorrelationAlert]:
    def http_row(event: NormalizedEvent) -> bool:
        return parse_log_context(event.raw_text).http_path is not None

    out = []
    for sl in _window_slices(rows, http_row):
        groups: dict[tuple[str, str], list] = defaultdict(list)
        for event, finding in sl:
            path = parse_log_context(event.raw_text).http_path or ""
            path_only = path.split("?", 1)[0]
            m = _ID_PATH.match(path_only)
            if not m:
                continue
            groups[(m.group("prefix"), m.group("suffix") or "")].append(
                (int(m.group("id")), event, finding)
            )
        for (prefix, suffix), items in groups.items():
            ids = sorted({i for i, _, _ in items})
            if len(ids) < ENUM_MIN:
                continue
            involved = [(e, f) for _, e, f in items]
            summary = (
                f"ID enumeration: {ip} requested {len(ids)} sequential IDs "
                f"under {prefix}*{suffix} ({ids[0]}–{ids[-1]})"
            )
            out.append(_alert("enumeration", ip, involved, summary))
    return out


def _path_enumeration(ip: str, rows) -> list[CorrelationAlert]:
    def interesting(event: NormalizedEvent) -> bool:
        ctx = parse_log_context(event.raw_text)
        if ctx.http_path is None:
            return False
        ua = ctx.user_agent or ""
        return bool(_SCANNER_UA.search(ua) or _SENSITIVE_PATH.search(ctx.http_path))

    out = []
    for sl in _window_slices(rows, interesting):
        paths = {
            (parse_log_context(event.raw_text).http_path or "").split("?", 1)[0]
            for event, _ in sl
        }
        if len(paths) < ENUM_MIN:
            continue
        summary = (
            f"Path enumeration: {ip} requested {len(paths)} sensitive or scanner paths"
        )
        out.append(_alert("enumeration", ip, sl, summary))
    return out
