from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from cyberlens.utility.linux import unescape_log_text
from cyberlens.utility.oom import (
    OomEvent,
    ProcessLookup,
    body,
    chain_lookups,
    coredump_lookup,
    epoch,
    near,
    oom_evidence,
    oom_facts,
    parse_oom_events,
    same_boot,
)
from cyberlens.utility.schema import DeviceIdentity, LogRecord

_NOISE = (
    re.compile(r"Failed to apply scheduling attributes", re.I),
    re.compile(r"\baudit(?:\[\d+\])?:", re.I),
    re.compile(r"SERVICE_START|SERVICE_STOP", re.I),
)

_SIG_NAMES = {
    "4": "SIGILL",
    "5": "SIGTRAP",
    "6": "SIGABRT",
    "7": "SIGBUS",
    "8": "SIGFPE",
    "9": "SIGKILL",
    "11": "SIGSEGV",
}


@dataclass
class RawIncident:
    kind: str
    severity: str
    title: str
    culprit: str
    culprit_component: str | None
    evidence: list[str] = field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None
    count: int = 1
    extra: dict[str, str] = field(default_factory=dict)
    facts: dict[str, Any] = field(default_factory=dict)
    # (boot_id, timestamp, pid or unit, log line) for each occurrence, used to link incidents.
    occurrences: list[tuple[str | None, str | None, str | None, str]] = field(default_factory=list)
    links: list[tuple["RawIncident", str, str]] = field(default_factory=list)
    oom: OomEvent | None = None


def _is_noise(message: str) -> bool:
    return any(p.search(message) for p in _NOISE)


def _nvidia_versions(device: DeviceIdentity) -> tuple[str | None, str | None]:
    for comp in device.components:
        if (comp.vendor_id or "") == "10de" or (comp.driver_name or "") == "nvidia" or (comp.vendor_name or "").lower() == "nvidia":
            return comp.driver_version, comp.userspace_version
    return None, None


def _is_nvidia_info(message: str) -> bool:
    low = message.lower()
    if "nvrm:" not in low and "nvidia" not in low:
        return False
    if re.search(r"assert|fail|error|xid|sbios|acpi|fallen", low):
        return False
    return bool(re.search(r"loading |initialized |persistence|nvlink core", low))


def _session_helper(unit: str) -> bool:
    low = unit.lower()
    return bool(
        re.search(r"^dbus-:", low)
        or "autostart.service" in low
        or "ksplash" in low
        or "imsettings" in low
        or "plasma-startupsound" in low
    )


def _basename(path: str) -> str:
    path = path.strip().strip('"')
    return path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] or path


def _touch(
    bucket: dict[tuple[str, str], RawIncident],
    raw: RawIncident,
    record: LogRecord,
    ref: str | None = None,
) -> None:
    key = (raw.kind, raw.culprit.lower())
    existing = bucket.get(key)
    stamp = record.timestamp
    snippet = record.message.strip()[:400]
    occurrence = (record.boot_id, stamp, ref, snippet)
    if existing is not None and ref and raw.kind == "app_crash":
        # The kernel and coredumpctl both report the same crash.
        if any(o[2] == ref and same_boot(o[0], record.boot_id) and near(o[1], stamp, 120) for o in existing.occurrences):
            if snippet and snippet not in existing.evidence and len(existing.evidence) < 12:
                existing.evidence.append(snippet)
            return
    if existing is None:
        raw.occurrences = [occurrence]
        raw.evidence = [snippet] if snippet else []
        raw.first_seen = stamp
        raw.last_seen = stamp
        raw.count = 1
        bucket[key] = raw
        return
    existing.count += 1
    if len(existing.occurrences) < 200:
        existing.occurrences.append(occurrence)
    for name, value in raw.facts.items():
        existing.facts.setdefault(name, value)
    if stamp:
        if existing.first_seen is None or stamp < existing.first_seen:
            existing.first_seen = stamp
        if existing.last_seen is None or stamp > existing.last_seen:
            existing.last_seen = stamp
    if snippet and snippet not in existing.evidence and len(existing.evidence) < 12:
        existing.evidence.append(snippet)


_ALLOC = re.compile(r"vmemmap alloc failure|page allocation failure|warn_alloc\+", re.I)
_OOPS = re.compile(r"\bOops:|kernel panic|BUG: unable to handle|general protection fault", re.I)
_USER_TRAP = re.compile(r"\btraps:\s")
_FRAME = re.compile(r"(?:^|\s)(\?\s+)?[\w.]+\+0x[0-9a-f]+/0x[0-9a-f]+(?:\s+\[([a-z0-9_]+)\])?")


def _is_kernel(rec: LogRecord) -> bool:
    proc = (rec.process or "").lower()
    return proc in {"kernel", ""} or "Call Trace:" in rec.message or "NVRM:" in rec.message


def _is_start(message: str) -> bool:
    if _USER_TRAP.search(message) or "invoked oom-killer" in message:
        return False
    return bool(_ALLOC.search(message) or _OOPS.search(message))


def _kernel_bursts(records: list[LogRecord]) -> list[list[LogRecord]]:
    """Collect each fault line with the trace that follows it."""
    kernel = [r for r in records if r.message and _is_kernel(r)]
    bursts: list[list[LogRecord]] = []
    i = 0
    while i < len(kernel):
        head = kernel[i]
        if not _is_start(head.message):
            i += 1
            continue
        block = [head]
        j = i + 1
        while j < len(kernel) and len(block) < 150:
            nxt = kernel[j]
            if not same_boot(head.boot_id, nxt.boot_id) or not near(head.timestamp, nxt.timestamp, 3):
                break
            if "invoked oom-killer" in nxt.message:
                break
            if _is_start(nxt.message) and "warn_alloc" not in nxt.message:
                # One fault often prints both "BUG:" and "Oops:" lines.
                if not (_OOPS.search(head.message) and _OOPS.search(nxt.message) and len(block) < 6):
                    break
            block.append(nxt)
            j += 1
            if "---[ end trace" in nxt.message:
                break
        bursts.append(block)
        i = j
    return bursts


def _trace(block: list[LogRecord]) -> tuple[str | None, str | None]:
    """First module in the faulting instruction or the reliable call frames."""
    for rec in block:
        line = body(rec.message)
        if line.startswith(("Modules linked in", "Tainted")):
            continue
        for m in _FRAME.finditer(line):
            if m.group(2) and not m.group(1):
                return m.group(2), line[:400]
    return None, None


def _logged_nvidia_versions(records: list[LogRecord]) -> list[tuple[LogRecord, str]]:
    found = []
    for rec in records:
        if "NVRM" not in (rec.message or ""):
            continue
        m = re.search(r"NVRM version:.*?(\d+\.\d+(?:\.\d+)?)", rec.message) or re.search(
            r"loading NVIDIA UNIX.*?(\d+\.\d+(?:\.\d+)?)", rec.message, re.I
        )
        if m:
            found.append((rec, m.group(1)))
    return found


def _oom_incident(ev: OomEvent, lookup: ProcessLookup | None) -> RawIncident:
    facts = oom_facts(ev, lookup)
    victim = facts.get("victim")
    if ev.killer == "systemd-oomd":
        title = f"systemd-oomd killed {victim}"
    elif victim:
        title = f"Out of memory: {victim} was killed"
    else:
        title = "Out-of-memory killer invoked"
    evidence = oom_evidence(ev)
    return RawIncident(
        kind="oom_kill",
        severity="crash",
        title=title,
        culprit=victim or "unknown",
        culprit_component="memory",
        evidence=evidence,
        first_seen=ev.timestamp,
        last_seen=ev.timestamp,
        extra={"victim": victim or ""},
        facts=facts,
        occurrences=[(ev.boot_id, ev.timestamp, str(ev.victim_pid) if ev.victim_pid else None, evidence[0])],
        oom=ev,
    )


def _link(a: RawIncident, b: RawIncident, reason: str, line: str) -> None:
    if any(other is b for other, _, _ in a.links):
        return
    a.links.append((b, reason, line))
    b.links.append((a, reason, line))


def _link_incidents(incidents: list[RawIncident]) -> None:
    """Link incidents only when a log line names the same PID, unit, or device."""
    for a in incidents:
        for b in incidents:
            if a is b:
                continue
            for boot, ts, ref, line in a.occurrences:
                if not ref:
                    continue
                for boot2, ts2, ref2, line2 in b.occurrences:
                    if not same_boot(boot, boot2) or epoch(ts) is None or epoch(ts2) is None:
                        continue
                    if a.kind == "oom_kill" and b.kind == "service_failed" and near(ts, ts2, 60):
                        ev = a.oom
                        units = set(ev.units) | set((ev.task_memcg or "").split("/")) if ev else set()
                        if ref2 in units and "oom-kill" in line2:
                            _link(a, b, f"{ref2} failed with result 'oom-kill' and held the killed process", line2)
                    elif a.kind == "gpu_reset" and b.kind == "app_crash" and ref == ref2 and near(ts, ts2, 120):
                        _link(a, b, f"the GPU error names PID {ref}, the process that crashed", line)
                    elif a.kind == "disk_io" and b.kind == "filesystem_error" and near(ts, ts2, 600):
                        if ref2 and (ref2 == ref or re.fullmatch(re.escape(ref) + r"p?\d+", ref2)):
                            _link(a, b, f"both errors name device {ref}", line2)


def detect_incidents(
    records: list[LogRecord],
    device: DeviceIdentity,
    *,
    process_lookup: ProcessLookup | None = None,
) -> list[RawIncident]:
    bucket: dict[tuple[str, str], RawIncident] = {}
    driver_version, _userspace = _nvidia_versions(device)
    logged = _logged_nvidia_versions(records)
    by_boot = {rec.boot_id: ver for rec, ver in logged if rec.boot_id}

    def version_for(rec: LogRecord) -> str | None:
        return by_boot.get(rec.boot_id or "", driver_version)

    for block in _kernel_bursts(records):
        _detect_kernel_blob(bucket, block, version_for(block[0]))

    for rec in records:
        msg = unescape_log_text(rec.message or "")
        if not msg or _is_noise(msg):
            continue
        _detect_line(bucket, rec, msg, version_for(rec))

    _detect_driver_mismatch(bucket, logged, device)
    lookup = chain_lookups(process_lookup, coredump_lookup(records))
    incidents = list(bucket.values()) + [_oom_incident(ev, lookup) for ev in parse_oom_events(records)]
    for inc in incidents:
        boots = {o[0] for o in inc.occurrences if o[0]}
        if inc.kind != "oom_kill":
            inc.facts.setdefault("occurrences", inc.count)
            if len(boots) > 1:
                inc.facts["boots_affected"] = len(boots)
    _link_incidents(incidents)
    return sorted(
        incidents,
        key=lambda i: (
            {"crash": 0, "warning": 1, "discrepancy": 2}.get(i.severity, 9),
            {"gpu": 0, "kernel": 0, "storage": 0, "hardware": 0, "memory": 0, "os": 2, "application": 3, "service": 4}.get(
                i.culprit_component or "", 5
            ),
            -i.count,
            -(epoch(i.last_seen) or 0.0),
        ),
    )


def _detect_kernel_blob(
    bucket: dict[tuple[str, str], RawIncident],
    block: list[LogRecord],
    driver_version: str | None,
) -> None:
    rec = block[0]
    blob = "\n".join(r.message for r in block)
    module, frame = _trace(block)
    m = re.search(r"Comm:\s+(\S+)", blob)
    comm = m.group(1) if m else None
    m = re.search(r"\bPID:\s*(\d+)", blob)
    pid = m.group(1) if m else None
    nvidia = bool(module and module.startswith("nvidia"))
    facts: dict[str, Any] = {}
    if module:
        facts["module_in_trace"] = module
        facts["trace_line"] = frame
    if comm:
        facts["task"] = comm
    if pid:
        facts["task_pid"] = int(pid)
    extra = {"module": module or "", "comm": comm or "", "driver_version": (driver_version or "") if nvidia else ""}
    if _ALLOC.search(rec.message):
        m = re.search(r"order[:=]\s*(\d+)", rec.message)
        if m:
            facts["order"] = int(m.group(1))
        if "__GFP_RETRY_MAYFAIL" in rec.message or "__GFP_NORETRY" in rec.message:
            facts["failure_allowed"] = True
        label = ("NVIDIA " if nvidia else "") + "kernel memory allocation failure"
        raw = RawIncident(
            kind="kernel_alloc_fail",
            severity="crash",
            title=label[0].upper() + label[1:],
            culprit=f"{module or 'kernel'} (triggered by {comm or 'unknown'})",
            culprit_component="gpu" if nvidia else "kernel",
            extra=extra,
            facts=facts,
        )
    else:
        raw = RawIncident(
            kind="kernel_oops",
            severity="crash",
            title="NVIDIA kernel oops or panic" if nvidia else "Kernel oops or panic",
            culprit=module or "kernel",
            culprit_component="kernel",
            extra=extra,
            facts=facts,
        )
    _touch(bucket, raw, rec, pid)
    if frame:
        target = bucket[(raw.kind, raw.culprit.lower())]
        if frame not in target.evidence and len(target.evidence) < 12:
            target.evidence.append(frame)


def _detect_line(
    bucket: dict[tuple[str, str], RawIncident],
    rec: LogRecord,
    msg: str,
    driver_version: str | None,
) -> None:
    if rec.source == "coredumpctl" or "coredump:" in msg:
        m = re.search(r"sig=(\d+)\s+exe=(\S+)", msg)
        exe = rec.process or "unknown"
        sig = None
        if m:
            sig = m.group(1)
            exe = _basename(m.group(2))
        else:
            m2 = re.search(r"(\S+)\s*$", msg)
            if rec.process:
                exe = rec.process
            elif m2:
                exe = _basename(m2.group(1))
        pm = re.search(r"pid=(\d+)", msg)
        sig_name = _SIG_NAMES.get(str(sig), f"signal {sig}" if sig else "fatal signal")
        # SIGTRAP is commonly a debugger/breakpoint dump, not a hard crash.
        severity = "warning" if str(sig) == "5" else "crash"
        _touch(
            bucket,
            RawIncident(
                kind="app_crash",
                severity=severity,
                title=f"Application crash ({sig_name})",
                culprit=exe,
                culprit_component="application",
                extra={"signal": sig_name, "exe": exe},
                facts={"executable": m.group(2) if m else exe, "signal": sig_name},
            ),
            rec,
            pm.group(1) if pm else None,
        )
        return

    m = re.search(r"segfault at .* in (\S+)", msg, re.I) or re.search(
        r"traps:\s+(\S+)\[.*?\]\s+general protection", msg, re.I
    )
    if m:
        exe = _basename(re.sub(r"\[.*$", "", m.group(1)))
        pm = re.search(r"(\S+)\[(\d+)\]", msg)
        _touch(
            bucket,
            RawIncident(
                kind="app_crash",
                severity="crash",
                title="Application crash (SIGSEGV)",
                culprit=exe,
                culprit_component="application",
                extra={"signal": "SIGSEGV", "exe": exe},
                facts={"faulting_binary": exe, "signal": "SIGSEGV"},
            ),
            rec,
            pm.group(2) if pm else None,
        )

    if re.search(r"\bNVRM:|Xid \(PCI|nvlddmkm", msg, re.I) and not _is_nvidia_info(msg):
        culprit = "nvidia"
        if driver_version:
            culprit = f"nvidia {driver_version}"
        kind = "nvidia_driver"
        title = "NVIDIA driver discrepancy"
        severity = "discrepancy"
        facts: dict[str, Any] = {"reported_by": "NVIDIA driver"}
        if re.search(r"SBIOS|ACPI D-Notifier|PshareStatus|platform power mode|target temp", msg, re.I):
            title = "NVIDIA platform request failed"
            facts["platform_request_failure"] = msg.strip()[:400]
        if "NV_ERR_NO_MEMORY" in msg:
            facts["driver_out_of_memory"] = msg.strip()[:400]
        ref = None
        if re.search(r"Xid|fallen off the bus|GPU has fallen", msg, re.I):
            kind = "gpu_reset"
            title = "NVIDIA GPU reset or Xid error"
            severity = "crash"
            x = re.search(r"Xid \([^)]*\):\s*(\d+)", msg)
            if x:
                facts["xid"] = int(x.group(1))
            p = re.search(r"\bpid=(\d+)", msg)
            if p:
                ref = p.group(1)
                facts["pid"] = int(ref)
        _touch(
            bucket,
            RawIncident(
                kind=kind,
                severity=severity,
                title=title,
                culprit=culprit,
                culprit_component="gpu",
                extra={"driver_version": driver_version or ""},
                facts=facts,
            ),
            rec,
            ref,
        )
        target = bucket[(kind, culprit.lower())]
        if "platform_request_failure" in facts:
            target.title = title

    if re.search(r"i915 .*\[drm\].*ERROR|amdgpu .*ring .*timeout|gpu hang", msg, re.I):
        _touch(
            bucket,
            RawIncident(
                kind="gpu_reset",
                severity="crash",
                title="GPU driver error",
                culprit="i915" if "i915" in msg.lower() else ("amdgpu" if "amdgpu" in msg.lower() else "gpu driver"),
                culprit_component="gpu",
            ),
            rec,
        )

    if re.search(r"display driver stopped responding|EventID=4101\b|LiveKernelEvent", msg, re.I):
        _touch(
            bucket,
            RawIncident(
                kind="gpu_reset",
                severity="crash",
                title="Display driver reset",
                culprit="display driver",
                culprit_component="gpu",
            ),
            rec,
        )

    if re.search(r"I/O error|medium error|nvme .* timeout|critical medium error|FAILED Result", msg, re.I):
        disk = "storage"
        m = re.search(r"\b((?:sd|hd|nvme|vd)[a-z0-9]+)\b", msg, re.I)
        if m:
            disk = m.group(1)
        _touch(
            bucket,
            RawIncident(
                kind="disk_io",
                severity="crash",
                title="Storage I/O error",
                culprit=disk,
                culprit_component="storage",
                facts={"device": disk} if m else {},
            ),
            rec,
            disk if m else None,
        )

    if re.search(
        r"EXT4-fs error|XFS .* error|BTRFS (?:error|critical|warning.*csum failed)|BTRFS.*forced readonly|"
        r"NTFS error|volume .* dirty|Remounting filesystem read-only",
        msg,
        re.I,
    ):
        fm = re.search(r"\b(EXT4|XFS|BTRFS|NTFS)\b", msg, re.I)
        dm = re.search(r"device (\w[\w-]*)", msg)
        fs_facts = {}
        if fm:
            fs_facts["filesystem"] = fm.group(1).lower()
        if dm:
            fs_facts["device"] = dm.group(1)
        _touch(
            bucket,
            RawIncident(
                kind="filesystem_error",
                severity="crash",
                title="Filesystem error",
                culprit="filesystem",
                culprit_component="storage",
                facts=fs_facts,
            ),
            rec,
            dm.group(1) if dm else None,
        )

    if re.search(r"Kernel-Power.*EventID=41\b|EventID=41 .*Kernel-Power|EventID=6008\b|previous shutdown.*unexpected", msg, re.I):
        _touch(
            bucket,
            RawIncident(
                kind="unexpected_reboot",
                severity="crash",
                title="Unexpected reboot or power loss",
                culprit="Kernel-Power",
                culprit_component="os",
            ),
            rec,
        )

    if re.search(
        r"(?:EventID=1001\b.*bugcheck|The computer has rebooted from a bugcheck|\bBugCheck\b.*0x[0-9a-f]+)",
        msg,
        re.I,
    ):
        code = "BugCheck"
        m = re.search(r"(0x[0-9a-fA-F]+)", msg)
        if m:
            code = m.group(1)
        _touch(
            bucket,
            RawIncident(
                kind="windows_bugcheck",
                severity="crash",
                title="Windows bug check",
                culprit=code,
                culprit_component="os",
                extra={"stop_code": code},
                facts={"stop_code": code} if m else {},
            ),
            rec,
        )

    if re.search(r"Application Error|EventID=1000\b", msg, re.I) and re.search(
        r"Faulting application|\.exe", msg, re.I
    ):
        app = "unknown.exe"
        module = None
        m = re.search(r"Faulting application name[=: ]+([^,|\s]+)", msg, re.I)
        if m:
            app = _basename(m.group(1))
        else:
            m = re.search(r"([\w.-]+\.exe)", msg, re.I)
            if m:
                app = m.group(1)
        m = re.search(r"Faulting module name[=: ]+([^,|\s]+)", msg, re.I)
        if m:
            module = _basename(m.group(1))
        culprit = f"{app} ({module})" if module else app
        _touch(
            bucket,
            RawIncident(
                kind="app_crash",
                severity="crash",
                title="Windows application crash",
                culprit=culprit,
                culprit_component="application",
                extra={"exe": app, "module": module or ""},
                facts={"executable": app, **({"faulting_module": module} if module else {})},
            ),
            rec,
        )

    if re.search(r"Application Hang|EventID=1002\b", msg, re.I):
        app = rec.process or "application"
        m = re.search(r"([\w.-]+\.exe)", msg, re.I)
        if m:
            app = m.group(1)
        _touch(
            bucket,
            RawIncident(
                kind="app_hang",
                severity="warning",
                title="Application hang",
                culprit=app,
                culprit_component="application",
            ),
            rec,
        )

    if re.search(r"\bWHEA|EventID=1[789].*WHEA-Logger|A hardware error", msg, re.I):
        _touch(
            bucket,
            RawIncident(
                kind="whea_hardware",
                severity="crash",
                title="Hardware error (WHEA)",
                culprit="WHEA",
                culprit_component="hardware",
            ),
            rec,
        )

    if re.search(r"Failed with result|entered failed state|The .* service terminated unexpectedly", msg, re.I):
        unit = rec.process or "service"
        m = re.search(r"(\S+\.(?:service|scope|mount|socket|swap|timer|path|automount|device))\b", msg)
        if m:
            unit = m.group(1).rstrip(":")
        unit = unescape_log_text(unit)
        full_unit = unit
        rm = re.search(r"Failed with result '([^']+)'", msg)
        unit = re.sub(r"@\d+\.service$", "@.service", unit)
        if _session_helper(unit):
            unit = "desktop session helper"
            title = "Desktop session helper failed"
        else:
            title = "Service failed"
        _touch(
            bucket,
            RawIncident(
                kind="service_failed",
                severity="warning",
                title=title,
                culprit=unit,
                culprit_component="service",
                facts={"unit": full_unit, **({"result": rm.group(1)} if rm else {})},
            ),
            rec,
            full_unit,
        )

    if re.search(r"\b(?:dnf5?|apt|apt-get|dpkg)\b(?!-).*(failed|error)|Windows Update.*failed|package .* failed to", msg, re.I):
        _touch(
            bucket,
            RawIncident(
                kind="update_failure",
                severity="discrepancy",
                title="Update or package transaction failed",
                culprit="package manager",
                culprit_component="os",
            ),
            rec,
        )

    if re.search(r"critical temperature|thermal shutdown|temperature above threshold", msg, re.I):
        _touch(
            bucket,
            RawIncident(
                kind="thermal_trip",
                severity="crash",
                title="Thermal trip",
                culprit="thermal management",
                culprit_component="hardware",
            ),
            rec,
        )


def _detect_driver_mismatch(
    bucket: dict[tuple[str, str], RawIncident],
    logged: list[tuple[LogRecord, str]],
    device: DeviceIdentity,
) -> None:
    """Compare versions from the newest boot only; older boots may predate an update."""
    latest = max(logged, key=lambda item: epoch(item[0].timestamp) or 0.0)[0] if logged else None
    versions: set[str] = set()
    source = None
    for rec, ver in logged:
        if latest is not None and rec.boot_id == latest.boot_id:
            versions.add(ver)
            source = rec.message.strip()[:400]
    module_ver, userspace_ver = _nvidia_versions(device)
    if module_ver:
        versions.add(module_ver)
    if userspace_ver:
        versions.add(userspace_ver)
    if len(versions) >= 2:
        facts: dict[str, Any] = {"versions": sorted(versions)}
        if module_ver:
            facts["loaded_module"] = module_ver
        if userspace_ver:
            facts["userspace"] = userspace_ver
        if source:
            facts["logged_version_line"] = source
        dummy = LogRecord(
            source="identity",
            message="NVIDIA driver versions: " + ", ".join(sorted(versions)),
            timestamp=latest.timestamp if latest else None,
        )
        _touch(
            bucket,
            RawIncident(
                kind="driver_mismatch",
                severity="discrepancy",
                title="NVIDIA driver version mismatch",
                culprit=" / ".join(sorted(versions)),
                culprit_component="gpu",
                facts=facts,
            ),
            dummy,
        )
