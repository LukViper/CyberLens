from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone

from cyberlens.http_parse import parse_access_log, parse_error_log
from cyberlens.patterns import IP_RE

_SYSLOG_TS = re.compile(
    r"\b(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})\b"
)
_ISO_TS = re.compile(r"\b(?P<iso>\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})\b")
_ACCESS_TS = re.compile(
    r"\[(?P<day>\d{2})/(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)/"
    r"(?P<year>\d{4}):(?P<hms>\d{2}:\d{2}:\d{2})"
)
_ERROR_TS = re.compile(
    r"\[(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+"
    r"(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+(?P<year>\d{4})\]"
)
_FROM_IP = re.compile(r"\bfrom\s+(" + IP_RE.pattern + r")\b", re.I)
_SRC_IP = re.compile(r"\bsrc=(" + IP_RE.pattern + r")\b", re.I)
_FIREWALL_DPORT = re.compile(r"\bdport=(\d{1,5})\b", re.I)
_AUDIT_TS = re.compile(r"msg=audit\((?P<epoch>\d+)(?:\.\d+)?:\d+\)")
_SYSLOG_HOST = re.compile(
    r"^(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+"
    r"\d{2}:\d{2}:\d{2}\s+(?P<host>\S+)\s+"
)
_ISO_HOST = re.compile(
    r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[+-]\d{2}:\d{2}|Z)?\s+(?P<host>\S+)"
)
_AUDIT_NODE = re.compile(r"\bnode=(?P<host>\S+)")
_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


@dataclass
class LogContext:
    source_ip: str | None
    timestamp: datetime | None
    timestamp_text: str | None
    dest_port: int | None
    http_status: int | None
    http_path: str | None
    user_agent: str | None
    format_name: str
    host: str | None = None


def parse_timestamp(line: str) -> tuple[datetime | None, str | None]:
    m = _ERROR_TS.search(line)
    if m:
        text = m.group(0)
        try:
            dt = datetime(
                int(m.group("year")),
                _MONTHS[m.group("mon")],
                int(m.group("day")),
                *[int(x) for x in m.group("hms").split(":")],
            )
            return dt, text
        except ValueError:
            return None, text
    m = _ACCESS_TS.search(line)
    if m:
        text = m.group(0)
        try:
            dt = datetime(
                int(m.group("year")),
                _MONTHS[m.group("mon")],
                int(m.group("day")),
                *[int(x) for x in m.group("hms").split(":")],
            )
            return dt, text
        except ValueError:
            return None, text
    m = _ISO_TS.search(line)
    if m:
        text = m.group("iso")
        try:
            return datetime.strptime(text.replace("T", " "), "%Y-%m-%d %H:%M:%S"), text
        except ValueError:
            return None, text
    m = _SYSLOG_TS.search(line)
    if m:
        text = m.group(0)
        try:
            # Dummy/syslog lines omit the year; keep month/day/time comparable within one file.
            year_m = re.search(r"\b(20\d{2})\b", line)
            dt = datetime(
                int(year_m.group(1)) if year_m else 2026,
                _MONTHS[m.group("mon")],
                int(m.group("day")),
                *[int(x) for x in m.group("hms").split(":")],
            )
            return dt, text
        except ValueError:
            return None, text
    m = _AUDIT_TS.search(line)
    if m:
        text = m.group(0)
        try:
            return datetime.fromtimestamp(int(m.group("epoch")), timezone.utc).replace(tzinfo=None), text
        except (ValueError, OSError, OverflowError):
            return None, text
    return None, None


def parse_host(line: str) -> str | None:
    m = _AUDIT_NODE.search(line)
    if m:
        return m.group("host")
    m = _SYSLOG_HOST.search(line)
    if m:
        return m.group("host")
    m = _ISO_HOST.search(line)
    if m:
        return m.group("host")
    return None


def parse_log_context(line: str) -> LogContext:
    ts, ts_text = parse_timestamp(line)
    req = parse_access_log(line)
    if req is not None:
        return LogContext(
            source_ip=req.client_ip,
            timestamp=ts,
            timestamp_text=ts_text or req.timestamp,
            dest_port=None,
            http_status=req.status,
            http_path=req.decoded_path,
            user_agent=req.user_agent,
            format_name="access",
            host=parse_host(line),
        )
    err = parse_error_log(line)
    if err is not None:
        return LogContext(
            source_ip=err.client_ip,
            timestamp=ts,
            timestamp_text=ts_text,
            dest_port=None,
            http_status=err.status,
            http_path=err.path,
            user_agent=None,
            format_name="error",
            host=parse_host(line),
        )
    src = None
    m = _SRC_IP.search(line)
    if m:
        src = m.group(1)
    if src is None:
        m = _FROM_IP.search(line)
        if m:
            src = m.group(1)
    dport = None
    m = _FIREWALL_DPORT.search(line)
    if m:
        dport = int(m.group(1))
    if parse_audit_needed(line):
        fmt = "audit"
    elif "firewall:" in line.lower() or "action=DROP" in line:
        fmt = "firewall"
    elif "dnsmasq" in line.lower() or " query[" in line.lower():
        fmt = "dns"
    else:
        fmt = "syslog"
    return LogContext(
        source_ip=src,
        timestamp=ts,
        timestamp_text=ts_text,
        dest_port=dport,
        http_status=None,
        http_path=None,
        user_agent=None,
        format_name=fmt,
        host=parse_host(line),
    )


def parse_audit_needed(line: str) -> bool:
    return "msg=audit(" in line


def access_ignore_spans(line: str) -> list[tuple[int, int]]:
    """Spans that must not be treated as server software or product versions."""
    spans: list[tuple[int, int]] = []
    req = parse_access_log(line)
    if req is None:
        return spans
    for m in re.finditer(r"\bHTTP/\d+(?:\.\d+)*\b", line, re.I):
        spans.append((m.start(), m.end()))
    # Request path inside quotes.
    q1 = line.find('"')
    if q1 >= 0:
        q2 = line.find('"', q1 + 1)
        if q2 > q1:
            spans.append((q1 + 1, q2))
    # Trailing quoted fields: referer and User-Agent.
    quotes = [i for i, ch in enumerate(line) if ch == '"']
    if len(quotes) >= 4:
        spans.append((quotes[-4] + 1, quotes[-3]))
        spans.append((quotes[-2] + 1, quotes[-1]))
    return spans


def span_ignored(start: int, end: int, spans: list[tuple[int, int]]) -> bool:
    return any(start >= s and end <= e for s, e in spans)
