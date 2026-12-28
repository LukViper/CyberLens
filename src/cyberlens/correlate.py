from __future__ import annotations

import re
from collections import defaultdict
from datetime import timedelta

from cyberlens.dns_detect import correlate_dns
from cyberlens.log_context import parse_log_context
from cyberlens.schema import CorrelationAlert, EventType, Finding, FindingStatus, NormalizedEvent

MODEL_VERSION = "corr-window-v0.4"
WINDOW = timedelta(minutes=10)
LONG_WINDOW = timedelta(hours=24)
BRUTE_FORCE_MIN = 5
LONG_BRUTE_FORCE_MIN = 10
PORT_SCAN_MIN = 5
ENUM_MIN = 5
SCAN_FAIL_MIN = 10
SCAN_PATH_MIN = 40
SCAN_PATH_FAIL_MIN = 8

_SSH_USER = re.compile(
    r"(?:Failed|Accepted)\s+(?:password|publickey)\s+for\s+(?:invalid user\s+)?(\S+)\s+from",
    re.I,
)
_SESSION_USER = re.compile(r"session opened for user\s+([^\s(]+)", re.I)
_SUDO_USER = re.compile(r"\bsudo(?:\[\d+\])?:\s+(\S+)\s+:", re.I)
_UID = re.compile(r"\buid=(\d+)\b")
_INTERNAL_IP = re.compile(r"^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[0-1])\.)")

_ID_PATH = re.compile(r"^(?P<prefix>.*?/)(?P<id>\d+)(?P<suffix>/.*)?$")
_SCANNER_UA = re.compile(r"(?i)\b(nikto|nmap|masscan|sqlmap|dirbuster|gobuster|wfuzz|wpscan)\b")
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
        alerts.extend(_long_brute_force(ip, rows, alerts))
        alerts.extend(_port_scan(ip, rows))
        alerts.extend(_id_enumeration(ip, rows))
        alerts.extend(_path_enumeration(ip, rows))
    alerts.extend(_lateral_movement(events, findings, alerts))
    alerts.extend(correlate_dns(events, findings))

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


def _window_slices(rows, predicate, window: timedelta = WINDOW):
    ordered = _sorted(rows)
    current: list[tuple[NormalizedEvent, Finding]] = []
    slices = []
    for row in ordered:
        if not predicate(row[0]):
            continue
        ctx = parse_log_context(row[0].raw_text)
        if current:
            first = parse_log_context(current[0][0].raw_text).timestamp
            if ctx.timestamp and first and (ctx.timestamp - first) > window:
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


def _long_brute_force(ip: str, rows, existing: list[CorrelationAlert]) -> list[CorrelationAlert]:
    if any(a.kind == "brute_force" and a.source_ip == ip for a in existing):
        return []
    out = []
    for sl in _window_slices(
        rows,
        lambda e: e.event_type == EventType.AUTHENTICATION_FAILURE,
        window=LONG_WINDOW,
    ):
        if len(sl) < LONG_BRUTE_FORCE_MIN:
            continue
        users = sorted(
            {
                ent.text
                for event, _ in sl
                for ent in event.entities
                if ent.type == "username"
            }
        )
        summary = (
            f"Slow brute-force login: {len(sl)} authentication failures from {ip} "
            f"within 24 hours"
            f"{' against users ' + ', '.join(users[:8]) if users else ''}"
        )
        out.append(_alert("brute_force", ip, sl, summary))
    return out


def _username(event: NormalizedEvent) -> str | None:
    # Prefer log-format parsers: sudo lines also mention USER=root.
    for pat in (_SSH_USER, _SESSION_USER, _SUDO_USER):
        m = pat.search(event.raw_text)
        if m:
            return m.group(1)
    for ent in event.entities:
        if ent.type == "username":
            return ent.text
    return None


def _lateral_movement(
    events: list[NormalizedEvent],
    findings: list[Finding],
    prior: list[CorrelationAlert],
) -> list[CorrelationAlert]:
    brute_ips = {a.source_ip for a in prior if a.kind == "brute_force"}
    rows = list(zip(events, findings))
    alerts: list[CorrelationAlert] = []
    uid_by_user: dict[str, str] = {}
    for event, _ in rows:
        user = _username(event)
        m = re.search(r"user\s+(\S+)\(uid=(\d+)\)", event.raw_text)
        if m:
            uid_by_user[m.group(1)] = m.group(2)
        elif user:
            um = _UID.search(event.raw_text)
            if um and "session opened" in event.raw_text:
                uid_by_user[user] = um.group(1)

    for origin_idx, (event, finding) in enumerate(rows):
        if event.event_type != EventType.AUTHENTICATION_SUCCESS:
            continue
        ctx = parse_log_context(event.raw_text)
        if not ctx.source_ip or ctx.source_ip not in brute_ips:
            continue
        low = event.raw_text.lower()
        if "accepted password" not in low and "accepted publickey" not in low:
            continue
        account = _username(event)
        if not account:
            continue
        origin_host = ctx.host
        involved: list[tuple[NormalizedEvent, Finding]] = [(event, finding)]
        hop_ip = None
        hosts = {origin_host} if origin_host else set()
        account_uid = uid_by_user.get(account)

        # File order is more reliable than mixed syslog / audit timestamps.
        for other, other_finding in rows[origin_idx + 1 :]:
            octx = parse_log_context(other.raw_text)
            other_low = other.raw_text.lower()
            other_user = _username(other)
            other_host = octx.host
            same_account = other_user == account
            uid_match = bool(account_uid and f"auid={account_uid}" in other.raw_text)
            accepted = "accepted password" in other_low or "accepted publickey" in other_low
            if accepted and same_account and other_host and origin_host and other_host != origin_host:
                password_hop = "accepted password" in other_low
                from_internal = bool(octx.source_ip and _INTERNAL_IP.match(octx.source_ip))
                from_hop = bool(hop_ip and octx.source_ip == hop_ip)
                if password_hop or from_hop or (from_internal and hop_ip is None):
                    involved.append((other, other_finding))
                    hosts.add(other_host)
                    if from_internal:
                        hop_ip = hop_ip or octx.source_ip
            elif (same_account or uid_match) and other_host and origin_host and other_host != origin_host:
                if other.attacks or other.event_type in {
                    EventType.PRIVILEGE_ESCALATION,
                    EventType.PROCESS_CREATION,
                }:
                    involved.append((other, other_finding))
                    hosts.add(other_host)
            elif hop_ip and octx.source_ip == hop_ip and other_host and other_host != origin_host:
                involved.append((other, other_finding))
                hosts.add(other_host)

        # Deduplicate while preserving order.
        seen: set[str] = set()
        unique = []
        for row in involved:
            if row[0].event_id in seen:
                continue
            seen.add(row[0].event_id)
            unique.append(row)
        if len(hosts) < 2:
            continue
        host_list = ", ".join(h for h in hosts if h)
        extra = f" via bastion IP {hop_ip}" if hop_ip else ""
        summary = (
            f"Lateral movement: account {account} after suspicious login from {ctx.source_ip} "
            f"appeared on {host_list}{extra}"
        )
        alerts.append(_alert("lateral_movement", ctx.source_ip or "", unique, summary))
    return alerts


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


def _http_probe(event: NormalizedEvent) -> bool:
    ctx = parse_log_context(event.raw_text)
    return ctx.format_name in {"access", "error"} and (
        ctx.http_path is not None or ctx.http_status is not None or ctx.source_ip is not None
    )


def _path_enumeration(ip: str, rows) -> list[CorrelationAlert]:
    """Flag scanning from request behaviour, not user-agent or path names."""
    out = []
    for sl in _window_slices(rows, _http_probe):
        fails = 0
        paths: set[str] = set()
        involved = []
        for event, finding in sl:
            ctx = parse_log_context(event.raw_text)
            if ctx.http_path:
                paths.add(ctx.http_path.split("?", 1)[0])
            if ctx.http_status in {403, 404}:
                fails += 1
            involved.append((event, finding))
        many_fails = fails >= SCAN_FAIL_MIN
        many_paths = len(paths) >= SCAN_PATH_MIN and fails >= SCAN_PATH_FAIL_MIN
        if not (many_fails or many_paths):
            continue
        summary = (
            f"HTTP scan: {ip} produced {fails} HTTP 403/404 responses "
            f"across {len(paths)} distinct paths"
        )
        out.append(_alert("enumeration", ip, involved, summary))
    return out
