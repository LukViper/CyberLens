from __future__ import annotations

import re
import xml.etree.ElementTree as ET

from cyberlens.utility.runner import CommandError, CommandRunner
from cyberlens.utility.schema import LogRecord

_EVENT_SPLIT = re.compile(r"<Event\b.*?</Event>", re.S | re.I)


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child(parent: ET.Element, name: str) -> ET.Element | None:
    for child in list(parent):
        if _local(child.tag) == name:
            return child
    return None


def _text(el: ET.Element | None) -> str | None:
    if el is None or el.text is None:
        return None
    value = el.text.strip()
    return value or None


def parse_windows_events_xml(text: str, source: str = "wevtutil") -> list[LogRecord]:
    chunks = _EVENT_SPLIT.findall(text or "")
    if not chunks and text.strip().startswith("<"):
        chunks = [text]
    records: list[LogRecord] = []
    for chunk in chunks:
        try:
            root = ET.fromstring(chunk)
        except ET.ParseError:
            continue
        system = _child(root, "System")
        event_id = provider = level = timestamp = None
        if system is not None:
            provider_el = _child(system, "Provider")
            if provider_el is not None:
                provider = provider_el.attrib.get("Name")
            event_id = _text(_child(system, "EventID"))
            level = _text(_child(system, "Level"))
            created = _child(system, "TimeCreated")
            if created is not None:
                timestamp = created.attrib.get("SystemTime")
        data_bits: list[str] = []
        event_data = _child(root, "EventData")
        if event_data is not None:
            for data in list(event_data):
                value = (data.text or "").strip()
                if not value:
                    continue
                name = data.attrib.get("Name")
                data_bits.append(f"{name}={value}" if name else value)
        rendering = _child(root, "RenderingInfo")
        rendered = _text(_child(rendering, "Message")) if rendering is not None else None
        parts = [p for p in (provider, f"EventID={event_id}" if event_id else None, rendered, " | ".join(data_bits)) if p]
        message = " ".join(parts)
        records.append(
            LogRecord(
                source=source,
                message=message,
                timestamp=timestamp,
                process=provider,
                priority=level,
                raw=chunk,
            )
        )
    return records


def collect_windows_logs(
    runner: CommandRunner,
    *,
    hours: int = 48,
    warnings: list[str] | None = None,
) -> tuple[list[LogRecord], list[str]]:
    notes = warnings if warnings is not None else []
    sources: list[str] = []
    records: list[LogRecord] = []
    hours = max(1, min(int(hours), 24 * 14))
    millis = hours * 3600 * 1000
    if not runner.which("wevtutil"):
        notes.append("wevtutil is not available; Windows Event Log was not read.")
        return records, sources
    query = f"*[System[(Level=1 or Level=2 or Level=3) and TimeCreated[timediff(@SystemTime) <= {millis}]]]"
    for channel in ("System", "Application"):
        argv = ["wevtutil", "qe", channel, f"/q:{query}", "/c:2000", "/rd:true", "/f:xml"]
        try:
            result = runner.run(argv, timeout=25)
        except CommandError as exc:
            notes.append(str(exc))
            continue
        if not result.ok:
            notes.append(f"wevtutil {channel} failed: {(result.stderr or result.stdout).strip()[:240]}")
            continue
        parsed = parse_windows_events_xml(result.stdout, source=f"wevtutil:{channel}")
        records.extend(parsed)
        sources.append(f"wevtutil:{channel}")
    return records, sources
