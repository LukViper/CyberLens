from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from cyberlens.utility.runner import CommandError, CommandRunner
from cyberlens.utility.schema import LogRecord

_MAX_LINES = 12000
_OOM_GREP = (
    "invoked oom-killer|Killed process [0-9]+|kernel OOM killer killed|killed by the OOM killer|"
    "due to memory pressure|due to memory used|systemd-oomd killed|Failed with result 'oom-kill'"
)


def _decode_message(value) -> str:
    if value is None:
        return ""
    if isinstance(value, list):
        try:
            return bytes(int(x) & 0xFF for x in value).decode("utf-8", "replace")
        except (TypeError, ValueError):
            return str(value)
    return str(value)


def _ts_from_journal(obj: dict) -> str | None:
    raw = obj.get("__REALTIME_TIMESTAMP")
    if not raw:
        return None
    try:
        micros = int(raw)
        return datetime.fromtimestamp(micros / 1_000_000, tz=timezone.utc).isoformat(timespec="microseconds")
    except (TypeError, ValueError, OSError, OverflowError):
        return str(raw)


def unescape_log_text(value: str) -> str:
    def _hex(match: re.Match[str]) -> str:
        try:
            return chr(int(match.group(1), 16))
        except ValueError:
            return match.group(0)

    return re.sub(r"\\x([0-9A-Fa-f]{2})", _hex, value)


def parse_journal_json_lines(text: str, source: str = "journalctl") -> list[LogRecord]:
    records: list[LogRecord] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            records.append(LogRecord(source=source, message=line, raw=line))
            continue
        message = unescape_log_text(_decode_message(obj.get("MESSAGE")))
        records.append(
            LogRecord(
                source=source,
                message=message,
                timestamp=_ts_from_journal(obj),
                process=_decode_message(obj.get("_COMM") or obj.get("SYSLOG_IDENTIFIER")) or None,
                priority=str(obj.get("PRIORITY")) if obj.get("PRIORITY") is not None else None,
                raw=line,
                boot_id=str(obj["_BOOT_ID"]) if obj.get("_BOOT_ID") else None,
            )
        )
    return records


_SYSLOG_TS = re.compile(
    r"^(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(?P<day>\d{1,2})\s+(?P<hms>\d{2}:\d{2}:\d{2})\s+"
)
_ISO_TS = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)


def _plain_timestamp(line: str) -> str | None:
    iso = _ISO_TS.match(line)
    if iso:
        raw = iso.group("iso").replace(" ", "T")
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            return datetime.fromisoformat(raw).isoformat()
        except ValueError:
            return iso.group("iso")
    syslog = _SYSLOG_TS.match(line)
    if not syslog:
        return None
    year = datetime.now().year
    try:
        stamp = datetime.strptime(
            f"{syslog.group('mon')} {syslog.group('day')} {year} {syslog.group('hms')}",
            "%b %d %Y %H:%M:%S",
        )
    except ValueError:
        return None
    return stamp.isoformat()


_BOOT_MARKER = re.compile(r"^--\s*Boot ([0-9a-f]+)\s*--$")


def parse_plain_log(text: str, source: str = "logfile") -> list[LogRecord]:
    records: list[LogRecord] = []
    boot_id: str | None = None
    for line in text.splitlines():
        if not line.strip():
            continue
        marker = _BOOT_MARKER.match(line.strip())
        if marker:
            boot_id = marker.group(1)
            continue
        records.append(
            LogRecord(
                source=source,
                message=unescape_log_text(line),
                raw=line,
                timestamp=_plain_timestamp(line),
                boot_id=boot_id,
            )
        )
    return records


def parse_coredump_json(text: str) -> list[LogRecord]:
    text = text.strip()
    if not text:
        return []
    try:
        rows = json.loads(text)
    except json.JSONDecodeError:
        return parse_plain_log(text, source="coredumpctl")
    if isinstance(rows, dict):
        rows = [rows]
    records: list[LogRecord] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        exe = row.get("exe") or "unknown"
        sig = row.get("sig")
        pid = row.get("pid")
        ts = None
        raw_time = row.get("time")
        if raw_time is not None:
            try:
                ts = datetime.fromtimestamp(int(raw_time) / 1_000_000, tz=timezone.utc).isoformat(timespec="microseconds")
            except (TypeError, ValueError, OSError, OverflowError):
                ts = str(raw_time)
        message = f"coredump: pid={pid} sig={sig} exe={exe} corefile={row.get('corefile')}"
        records.append(
            LogRecord(
                source="coredumpctl",
                message=message,
                timestamp=ts,
                process=Path(str(exe)).name,
                priority="3",
                raw=json.dumps(row, sort_keys=True),
            )
        )
    return records


def collect_linux_logs(
    runner: CommandRunner,
    *,
    hours: int = 48,
    warnings: list[str] | None = None,
) -> tuple[list[LogRecord], list[str]]:
    notes = warnings if warnings is not None else []
    sources: list[str] = []
    records: list[LogRecord] = []
    hours = max(1, min(int(hours), 24 * 14))

    if runner.which("journalctl"):
        since = f"{hours} hours ago"

        def query(source: str, *args: str, limit: int = _MAX_LINES) -> list[LogRecord] | None:
            argv = ["journalctl", *args, "-n", str(limit), "--no-pager", "-o", "json"]
            try:
                result = runner.run(argv, timeout=25)
            except CommandError as exc:
                notes.append(str(exc))
                return None
            if result.ok:
                return parse_journal_json_lines(result.stdout, source=source)
            if "-g" in args and not result.stderr.strip():
                return []  # journalctl -g exits 1 when nothing matches.
            notes.append(f"{source} failed: {(result.stderr or result.stdout).strip()[:240]}")
            return None

        journal_ok = False
        # `_TRANSPORT=kernel` covers every boot in the window; `-k` covers only the current one.
        kernel = query("journalctl:kernel", "_TRANSPORT=kernel", "--since", since)
        if kernel is not None:
            records.extend(kernel)
            sources.append("journalctl:kernel")
            journal_ok = True
        # Errors get their own budget so noisy warnings cannot push them out.
        for source, prio in (("journalctl:error", "err"), ("journalctl:warning", "warning..warning")):
            parsed = query(source, "--since", since, "-p", prio)
            if parsed is not None:
                records.extend(parsed)
                sources.append(source)
                journal_ok = True

        if journal_ok:
            hits = query("journalctl:oom", "--since", since, "-g", _OOM_GREP, limit=500) or []
            extra = list(hits)
            if kernel and len(kernel) >= _MAX_LINES:
                earliest = kernel[0].timestamp or ""
                notes.append(f"Only the newest {_MAX_LINES} kernel lines were read. Older OOM kills were fetched separately.")
                last = 0.0
                fetched = 0
                for hit in hits:
                    if not hit.timestamp or hit.timestamp > earliest or (hit.process or "kernel") != "kernel":
                        continue
                    at = datetime.fromisoformat(hit.timestamp).timestamp()
                    if at - last < 10 or fetched >= 10:
                        continue
                    last = at
                    fetched += 1
                    extra.extend(
                        query("journalctl:oom", "_TRANSPORT=kernel", "--since", f"@{int(at) - 10}",
                              "--until", f"@{int(at) + 10}", limit=6000) or []
                    )
            if extra:
                records.extend(extra)
                sources.append("journalctl:oom")
        if not journal_ok:
            notes.append("journalctl did not return readable logs.")
            if runner.which("dmesg"):
                try:
                    result = runner.run(["dmesg", "--ctime"], timeout=12)
                    if result.ok and result.stdout.strip():
                        records.extend(parse_plain_log(result.stdout, source="dmesg"))
                        sources.append("dmesg")
                    elif result.stderr:
                        notes.append(f"dmesg failed: {result.stderr.strip()[:200]}")
                except CommandError as exc:
                    notes.append(str(exc))
    else:
        notes.append("journalctl is not available.")
        if runner.which("dmesg"):
            try:
                result = runner.run(["dmesg", "--ctime"], timeout=12)
                if result.ok and result.stdout.strip():
                    records.extend(parse_plain_log(result.stdout, source="dmesg"))
                    sources.append("dmesg")
            except CommandError as exc:
                notes.append(str(exc))

    if runner.which("coredumpctl"):
        argv = ["coredumpctl", "list", "--no-pager", "--json=short", "--since", f"{hours} hours ago"]
        try:
            result = runner.run(argv, timeout=20)
            if result.ok:
                parsed = parse_coredump_json(result.stdout)
                records.extend(parsed)
                sources.append("coredumpctl")
            elif "No coredumps" in (result.stderr + result.stdout):
                sources.append("coredumpctl")
            else:
                # Older coredumpctl may not support --json=short or --since.
                fallback = runner.run(["coredumpctl", "list", "--no-pager"], timeout=20)
                if fallback.ok:
                    records.extend(parse_plain_log(fallback.stdout, source="coredumpctl"))
                    sources.append("coredumpctl")
                else:
                    notes.append(f"coredumpctl failed: {(result.stderr or fallback.stderr).strip()[:240]}")
        except CommandError as exc:
            notes.append(str(exc))
    else:
        notes.append("coredumpctl is not available.")

    return records, sources
