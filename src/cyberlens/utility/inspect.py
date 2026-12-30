from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from cyberlens.utility.detect import detect_incidents
from cyberlens.utility.diagnose import diagnose_incidents, identify_primary_problem
from cyberlens.utility.identity import collect_identity, detect_platform
from cyberlens.utility.linux import collect_linux_logs, parse_plain_log
from cyberlens.utility.oom import live_process_lookup
from cyberlens.utility.runner import CommandRunner, LiveRunner
from cyberlens.utility.schema import (
    UTILITY_SCHEMA,
    UTILITY_VERSION,
    DeviceIdentity,
    HealthReport,
    LogRecord,
)
from cyberlens.utility.scrape import Fetcher, scrape_solutions
from cyberlens.utility.windows import collect_windows_logs, parse_windows_events_xml


def _dedup_records(records: list[LogRecord]) -> list[LogRecord]:
    # Keep the last copy: the targeted OOM query runs last and holds whole blocks in order.
    seen: set[tuple[str | None, str]] = set()
    out: list[LogRecord] = []
    for rec in reversed(records):
        key = (rec.timestamp, rec.message)
        if key in seen:
            continue
        seen.add(key)
        out.append(rec)
    out.reverse()
    # Overlapping queries arrive out of order; block parsing needs time order.
    if out and all(r.timestamp for r in out):
        out.sort(key=lambda r: r.timestamp or "")
    return out


def inspect_device(
    *,
    hours: int = 48,
    online: bool = False,
    log_text: str | None = None,
    log_path: Path | None = None,
    windows_xml: str | None = None,
    platform_name: str | None = None,
    sys_root: Path | None = None,
    runner: CommandRunner | None = None,
    fetcher: Fetcher | Callable[[str], str] | None = None,
    data_dir: Path | None = None,
    live_logs: bool = True,
) -> HealthReport:
    """Read-only device inspection. Never writes system state or applies fixes."""
    warnings: list[str] = []
    run = runner or LiveRunner()
    plat = detect_platform(platform_name)
    device = collect_identity(
        sys_root=sys_root,
        runner=run,
        platform_name=plat,
        warnings=warnings,
    )
    records: list[LogRecord] = []
    sources: list[str] = []

    if log_path is not None:
        text = Path(log_path).read_text(encoding="utf-8", errors="replace")
        records.extend(parse_plain_log(text, source=str(log_path)))
        sources.append(str(log_path))
        live_logs = False
    if log_text:
        records.extend(parse_plain_log(log_text, source="provided"))
        sources.append("provided")
        live_logs = False
    if windows_xml:
        records.extend(parse_windows_events_xml(windows_xml, source="provided-windows-xml"))
        sources.append("provided-windows-xml")
        live_logs = False

    if live_logs:
        if plat == "windows":
            got, src = collect_windows_logs(run, hours=hours, warnings=warnings)
        else:
            got, src = collect_linux_logs(run, hours=hours, warnings=warnings)
        records.extend(got)
        sources.extend(src)
        records = _dedup_records(records)

    lookup = None
    if live_logs and plat == "linux":
        lookup = live_process_lookup(sys_root or Path("/"))
    raws = detect_incidents(records, device, process_lookup=lookup)
    incidents = diagnose_incidents(raws, device, data_dir=data_dir)
    if online and incidents:
        scrape_solutions(
            incidents,
            device,
            fetcher=fetcher,
            pause_seconds=0.0 if fetcher is not None else 0.8,
            warnings=warnings,
        )
    elif online and not incidents:
        warnings.append("Web lookup skipped because no crash or discrepancy was found.")

    if any(i.severity == "crash" for i in incidents):
        status = "crash_found"
    elif incidents:
        status = "discrepancy_found"
    else:
        status = "clean"

    return HealthReport(
        schema=UTILITY_SCHEMA,
        utility_version=UTILITY_VERSION,
        scanned_at=datetime.now(timezone.utc).isoformat(),
        platform=plat,
        online=online,
        device=device,
        sources_read=sources,
        warnings=warnings,
        records_examined=len(records),
        incidents=incidents,
        status=status,
        lookback_hours=hours if live_logs else 0,
        primary_problem=identify_primary_problem(incidents, device),
    )


def inspect_logs(
    log_text: str,
    *,
    device: DeviceIdentity | None = None,
    online: bool = False,
    data_dir: Path | None = None,
    fetcher: Fetcher | None = None,
) -> HealthReport:
    """Analyze already-collected log text. Used by tests and later UpdateGuard adapters."""
    if device is None:
        return inspect_device(log_text=log_text, online=online, data_dir=data_dir, fetcher=fetcher, live_logs=False)
    warnings: list[str] = []
    records = parse_plain_log(log_text, source="provided")
    raws = detect_incidents(records, device)
    incidents = diagnose_incidents(raws, device, data_dir=data_dir)
    if online and incidents:
        scrape_solutions(
            incidents,
            device,
            fetcher=fetcher,
            pause_seconds=0.0 if fetcher is not None else 0.8,
            warnings=warnings,
        )
    status = "crash_found" if any(i.severity == "crash" for i in incidents) else ("discrepancy_found" if incidents else "clean")
    return HealthReport(
        schema=UTILITY_SCHEMA,
        utility_version=UTILITY_VERSION,
        scanned_at=datetime.now(timezone.utc).isoformat(),
        platform=device.platform,
        online=online,
        device=device,
        sources_read=["provided"],
        warnings=warnings,
        records_examined=len(records),
        incidents=incidents,
        status=status,
        lookback_hours=0,
        primary_problem=identify_primary_problem(incidents, device),
    )
