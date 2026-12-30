from __future__ import annotations

import json
from pathlib import Path

from cyberlens.utility.advice import build_advice
from cyberlens.utility.detect import RawIncident
from cyberlens.utility.oom import epoch, human
from cyberlens.utility.schema import DeviceIdentity, Incident, Solution

_FALLBACK = {
    "cause": "The log shows a fault, but not its underlying cause.",
    "why": "The matching log lines are the only evidence.",
    "solutions": [
        {"kind": "check", "text": "Read the log lines around this event for more detail."},
    ],
}


def _data_dir(data_dir: Path | None) -> Path:
    return data_dir or Path(__file__).resolve().parents[3] / "data"


def load_solution_kb(data_dir: Path | None = None) -> dict:
    path = _data_dir(data_dir) / "device_solutions.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _culprit_version(raw: RawIncident, device: DeviceIdentity) -> str | None:
    if raw.extra.get("driver_version"):
        return raw.extra["driver_version"]
    if raw.culprit_component == "gpu":
        nvidia = "nvidia" in raw.culprit.lower()
        for comp in device.components:
            is_nvidia = (comp.vendor_id == "10de") or (comp.driver_name or "") == "nvidia"
            if nvidia and is_nvidia and comp.driver_version:
                return comp.driver_version
        for comp in device.components:
            if comp.category == "gpu" and comp.driver_version and not nvidia and (comp.driver_name or "") == raw.culprit:
                return comp.driver_version
    if raw.culprit_component in {"os", "kernel"}:
        return device.kernel_or_build
    return None


def build_search_query(raw: RawIncident, device: DeviceIdentity) -> str:
    culprit = raw.culprit.split("(")[0].strip()
    bits: list[str] = [culprit, raw.kind.replace("_", " ")]
    if raw.kind == "oom_kill":
        bits = ["out of memory killer", (raw.facts.get("constraint") or "").replace("_", " ")]
    if device.model:
        bits.append(device.model)
    os_label = " ".join(x for x in (device.os_name, device.os_version) if x)
    if os_label:
        bits.append(os_label)
    if device.kernel_or_build:
        bits.append(device.kernel_or_build)
    version = _culprit_version(raw, device)
    if version:
        bits.append(version)
    nvidia_culprit = "nvidia" in raw.culprit.lower() or raw.kind in {"nvidia_driver", "driver_mismatch"}
    if nvidia_culprit:
        gpu = next(
            (
                c
                for c in device.components
                if c.category == "gpu"
                and (
                    (c.vendor_id == "10de")
                    or ((c.vendor_name or "").lower() == "nvidia")
                    or "nvidia" in (c.product_name or "").lower()
                )
            ),
            None,
        )
        if gpu and gpu.product_name:
            bits.append(gpu.product_name)
    elif raw.culprit_component == "gpu":
        gpu = next((c for c in device.components if (c.driver_name or "") == raw.culprit or (c.driver_name or "") in raw.culprit), None)
        if gpu is None:
            gpu = next((c for c in device.components if c.category == "gpu" and (c.vendor_id or "") != "10de"), None)
        if gpu and gpu.product_name:
            bits.append(gpu.product_name)
    bits.append("fix")
    cleaned: list[str] = []
    seen: set[str] = set()
    for bit in bits:
        token = " ".join(str(bit).replace("/", " ").split())
        key = token.lower()
        if not token or key in seen:
            continue
        seen.add(key)
        cleaned.append(token)
    return " ".join(cleaned)[:280]


def official_links(device: DeviceIdentity, query: str, raw: RawIncident | None = None) -> list[Solution]:
    from urllib.parse import quote_plus

    q = quote_plus(query)
    links = [
        Solution(
            text="Search public reports for this device, OS version, and culprit.",
            source="search",
            url=f"https://duckduckgo.com/?q={q}",
            title="Web search",
        )
    ]
    distro = (device.distro_id or "").lower()
    if distro == "fedora":
        links.append(
            Solution(
                text="Search Fedora / Red Hat Bugzilla for matching reports.",
                source="official",
                url=f"https://bugzilla.redhat.com/buglist.cgi?quicksearch={q}",
                title="Red Hat Bugzilla",
            )
        )
    elif distro in {"ubuntu", "debian"}:
        links.append(
            Solution(
                text="Search Launchpad bugs for this package and release.",
                source="official",
                url=f"https://bugs.launchpad.net/bugs/+bugs?field.searchtext={q}",
                title="Launchpad",
            )
        )
    if device.os_family == "windows":
        links.append(
            Solution(
                text="Search Microsoft Support for this Windows build and stop code or faulting module.",
                source="official",
                url=f"https://support.microsoft.com/search?query={q}",
                title="Microsoft Support",
            )
        )
    nvidia_related = raw is None or "nvidia" in raw.culprit.lower() or raw.kind in {"nvidia_driver", "driver_mismatch"}
    hardware_related = raw is None or raw.culprit_component in {"gpu", "kernel", "hardware", "storage", "os"}
    if nvidia_related and any((c.vendor_id == "10de") or ((c.vendor_name or "").lower() == "nvidia") for c in device.components):
        links.append(
            Solution(
                text="Check NVIDIA driver release notes for this GPU and driver branch.",
                source="official",
                url="https://www.nvidia.com/en-us/drivers/",
                title="NVIDIA drivers",
            )
        )
    if hardware_related and device.manufacturer and "asus" in device.manufacturer.lower():
        links.append(
            Solution(
                text="Check the ASUS support page for this model BIOS and driver pack.",
                source="official",
                url="https://www.asus.com/support/",
                title="ASUS support",
            )
        )
    return links


def _mib(value: int | None) -> str:
    return human(None if value is None else value * 1024)


def _assess_oom(raw: RawIncident) -> tuple[str, str, str | None, str, list[str]]:
    ev, f = raw.oom, raw.facts
    assert ev is not None
    lines = ev.lines
    missing: list[str] = []
    victim = f.get("victim")
    users = f.get("top_memory_users") or []

    if ev.killer == "systemd-oomd":
        cause = f"systemd-oomd stopped {victim} because memory pressure or swap use passed its limit."
        return "confirmed", cause, lines.get("kill") or lines.get("unit"), "systemd-oomd acts before the kernel OOM killer and does not log a process table.", [
            "Which processes were using memory at that time. systemd-oomd does not log them."
        ]

    if not victim:
        missing.append("The 'Killed process' line naming the process that was killed.")
    if not ev.trigger:
        missing.append("The 'invoked oom-killer' line naming the process that requested memory.")
    if not ev.constraint:
        missing.append("The 'oom-kill:constraint=' line showing whether the whole system or one cgroup ran out.")
    if ev.swap_total_kb is None and ev.constraint != "cgroup":
        missing.append("The 'Free swap' and 'Total swap' lines from the OOM report.")
    if not users:
        missing.append("The process table from the OOM report, needed to see what used the memory.")
    for u in users[:4]:
        if u.get("unidentified"):
            missing.append(f"The command line of the '{u['name']}' processes. The kernel log records only that short name.")

    swap_full = bool(ev.swap_total_kb) and ev.swap_free_kb is not None and ev.swap_free_kb <= ev.swap_total_kb * 0.05
    if ev.constraint == "cgroup":
        limit = f" of {_mib(f['cgroup_limit_mib'])}" if f.get("cgroup_limit_mib") else ""
        conf, cause, line = "confirmed", f"The cgroup {ev.oom_memcg or '(not named)'} reached its memory limit{limit}.", lines.get("constraint") or lines.get("kill")
    elif ev.constraint == "global_oom":
        conf, line = "confirmed", lines.get("constraint")
        cause = "The whole system ran out of memory"
        if swap_full:
            cause += f" and swap was exhausted ({human(ev.swap_free_kb)} free of {human(ev.swap_total_kb)})."
        elif ev.swap_total_kb == 0:
            cause += " and no swap was configured."
        elif ev.swap_total_kb and ev.swap_free_kb is not None:
            cause += f", although {human(ev.swap_free_kb)} of {human(ev.swap_total_kb)} swap was still free."
        else:
            cause += "."
    elif ev.constraint:
        conf, cause, line = "confirmed", f"Memory ran out within a {ev.constraint} limit.", lines.get("constraint") or lines.get("kill")
    elif swap_full:
        conf, cause, line = "likely", f"The system likely ran out of memory; {human(ev.swap_free_kb)} of {human(ev.swap_total_kb)} swap was free.", lines.get("swap_free")
    else:
        conf, line = "unknown", lines.get("kill") or lines.get("trigger")
        cause = "The OOM killer ran, but the available lines do not show whether the whole system or one cgroup ran out of memory."

    why: list[str] = []
    if victim:
        adj = f" Its oom_score_adj was {ev.victim_oom_score_adj}, which makes the kernel more likely to pick it." if (ev.victim_oom_score_adj or 0) > 0 else ""
        why.append(f"{victim} was the process killed.{adj}")
    if ev.trigger:
        why.append(f"{ev.trigger} made the memory request that triggered the kill, which does not mean it used the most memory.")
    if users:
        top = users[0]
        share = top["share_percent"]
        usage = f"{top['name']} was the largest memory user at {_mib(top['total_mib'])} ({share}% of the total in the table)."
        if share >= 30:
            why.append(f"{usage} It is the likely main contributor.")
            f["likely_contributor"] = {"name": top["name"], "confidence": "likely", "basis": f"{share}% of RAM plus swap in the kill-time process table"}
        else:
            why.append(f"{usage} No single program dominated, so the main contributor is unknown.")
            f["likely_contributor"] = {"name": None, "confidence": "unknown", "basis": "no program held 30% or more of the memory in the table"}
    return conf, cause, line, " ".join(why) or "The log shows only that the OOM killer ran.", missing


def assess(raw: RawIncident, spec: dict) -> tuple[str, str, str | None, str, list[str]]:
    """Return (confidence, cause, supporting line, explanation, missing evidence)."""
    if raw.kind == "oom_kill" and raw.oom is not None:
        return _assess_oom(raw)
    f = raw.facts
    first = raw.evidence[0] if raw.evidence else None
    why = spec.get("why") or _FALLBACK["why"]
    unknown = spec.get("cause") or _FALLBACK["cause"]
    kind = raw.kind

    if kind == "kernel_alloc_fail":
        order = f" (order {f['order']})" if "order" in f else ""
        allowed = " The request was marked as allowed to fail, so the caller may have recovered." if f.get("failure_allowed") else ""
        if f.get("module_in_trace"):
            return ("likely", f"The kernel could not supply a memory block{order} requested from {f['module_in_trace']}.",
                    f.get("trace_line") or first,
                    f"The call trace passes through {f['module_in_trace']} while {f.get('task', 'a task')} was running.{allowed} The trace shows who asked for memory. It does not prove that module is faulty.",
                    ["How much memory was free and how fragmented it was at that time."])
        return ("unknown", f"The kernel could not supply a memory block{order}. The trace names no module.", first, why + allowed,
                ["A call trace naming the requesting module."])
    if kind == "kernel_oops":
        if f.get("module_in_trace"):
            return ("likely", f"The kernel faulted in or near {f['module_in_trace']}.", f.get("trace_line") or first,
                    f"{f['module_in_trace']} is the first module in the trace. Memory corrupted earlier by other code or by hardware can surface there.", [])
        return ("unknown", unknown, first, why, ["A call trace or faulting instruction that names a module."])
    if kind == "nvidia_driver":
        if f.get("platform_request_failure"):
            return ("likely", "The NVIDIA driver could not complete a platform request to the firmware (SBIOS/ACPI).",
                    f["platform_request_failure"],
                    "The driver reports that the firmware request failed. The log does not show whether the firmware or the driver is at fault, or whether anything else was affected.",
                    ["Any symptom you noticed at the same time, such as a freeze or a fan or power problem."])
        if f.get("driver_out_of_memory"):
            return ("unknown", "The NVIDIA driver reported that it was out of memory. The log does not say why.", f["driver_out_of_memory"], why,
                    ["GPU memory use at that time."])
        return ("unknown", unknown, first, why, ["Any symptom you noticed at the same time."])
    if kind == "gpu_reset":
        if "xid" in f:
            return ("unknown", f"The NVIDIA driver reported Xid {f['xid']}. The log alone does not establish the underlying cause.", first, why,
                    ["What was running on the GPU at that time."])
        return ("unknown", unknown, first, why, ["What was running on the GPU at that time."])
    if kind == "driver_mismatch":
        if f.get("loaded_module") and f.get("userspace") and f["loaded_module"] != f["userspace"]:
            return ("confirmed", f"The loaded NVIDIA module ({f['loaded_module']}) and userspace driver ({f['userspace']}) differ.", first, why, [])
        return ("likely", "The NVIDIA version in the newest boot's log differs from the installed version.", f.get("logged_version_line") or first, why,
                ["The module and userspace versions currently loaded."])
    if kind == "app_crash":
        how = f" with {f['signal']}" if f.get("signal") else ""
        where = f.get("faulting_module") or f.get("faulting_binary")
        if where:
            return ("unknown", f"The application crashed{how} in {where}. The log does not show why.", first, why,
                    ["A stack trace or crash report from the application."])
        return ("unknown", f"{raw.culprit} crashed{how}. The log does not show why.", first, why,
                ["The stack trace from the crash dump."])
    if kind == "service_failed":
        for other, reason, line in raw.links:
            if other.kind == "oom_kill":
                return ("confirmed", f"The unit failed because the OOM killer stopped a process in it ({other.culprit}).", line, reason + ".", [])
        result = f" with result '{f['result']}'" if f.get("result") else ""
        if f.get("result") == "oom-kill":
            return ("confirmed", "The unit failed because an OOM killer stopped a process in it.", first, why,
                    ["The OOM report for this kill."])
        return ("unknown", f"The service failed{result}. This line does not say why.", first, why,
                ["The service's own log lines just before the failure."])
    if kind == "filesystem_error":
        for other, reason, line in raw.links:
            if other.kind == "disk_io":
                return ("likely", f"Storage I/O errors on {other.culprit} likely caused the filesystem error.", other.evidence[0], reason + ".", [])
        return ("unknown", unknown, first, why, ["The disk's health report."])
    if kind == "disk_io":
        return ("unknown", f"The storage stack reported errors{' on ' + f['device'] if f.get('device') else ''}. The log does not show whether the disk, connection, or driver is at fault.",
                first, why, ["The disk's health (SMART) report."])
    if kind == "windows_bugcheck" and f.get("stop_code"):
        return ("unknown", f"Windows stopped with bug check {f['stop_code']}. The event does not name the faulty component.", first, why,
                ["An analysis of the crash dump naming the faulting driver."])
    return ("unknown", unknown, first, why, list(spec.get("missing") or []))


def diagnose_incidents(
    raws: list[RawIncident],
    device: DeviceIdentity,
    *,
    data_dir: Path | None = None,
) -> list[Incident]:
    kb = load_solution_kb(data_dir)
    kinds = kb.get("kinds") or {}
    incidents: list[Incident] = []
    ids = {id(raw): f"inc-{idx:03d}" for idx, raw in enumerate(raws, start=1)}
    for raw in raws:
        spec = kinds.get(raw.kind) or _FALLBACK
        query = build_search_query(raw, device)
        confidence, cause, line, why, missing = assess(raw, spec)
        solutions = build_advice(raw, device, spec.get("solutions") or _FALLBACK["solutions"])
        solutions.extend(official_links(device, query, raw))
        version = _culprit_version(raw, device)
        incidents.append(
            Incident(
                incident_id=ids[id(raw)],
                kind=raw.kind,
                severity=raw.severity,
                title=raw.title,
                cause=cause,
                culprit=raw.culprit,
                culprit_component=raw.culprit_component,
                culprit_version=version,
                why=why,
                evidence=list(raw.evidence),
                first_seen=raw.first_seen,
                last_seen=raw.last_seen,
                count=raw.count,
                search_query=query,
                solutions=solutions,
                cause_confidence=confidence,
                cause_evidence=line,
                facts=dict(raw.facts),
                missing=missing,
                related=[
                    {"incident_id": ids[id(o)], "title": o.title, "reason": reason, "evidence": ev}
                    for o, reason, ev in raw.links
                    if id(o) in ids
                ],
            )
        )
    return incidents


def _tier(inc: Incident) -> int:
    if inc.kind in {"kernel_alloc_fail", "nvidia_driver", "gpu_reset", "kernel_oops"} or inc.culprit_component in {"gpu", "kernel"}:
        return 0
    # A fully logged OOM kill ranks with kernel faults; a fragment ranks lower.
    if inc.kind == "oom_kill" and inc.cause_confidence == "confirmed":
        return 0
    if inc.culprit_component in {"storage", "hardware"}:
        return 1
    if inc.culprit_component == "memory":
        return 2
    return 3


def identify_primary_problem(incidents: list[Incident], device: DeviceIdentity) -> dict | None:
    if not incidents:
        return None
    gpu = [i for i in incidents if i.culprit_component == "gpu"]
    system_crashes = [
        i
        for i in incidents
        if i.severity == "crash" and i.culprit_component in {"gpu", "kernel", "storage", "hardware", "memory"}
    ]
    pool = system_crashes or [i for i in incidents if i.severity == "crash"] or gpu or incidents
    best = min(_tier(i) for i in pool)
    lead = max((i for i in pool if _tier(i) == best), key=lambda i: epoch(i.last_seen) or 0.0)
    culprit = lead.culprit
    if lead.culprit_version and "nvidia" in culprit.lower() and lead.culprit_version not in culprit:
        culprit = f"{culprit}, NVIDIA driver {lead.culprit_version}"
    return {
        "title": lead.title,
        "kind": lead.kind,
        "culprit": culprit,
        "cause": lead.cause,
        "cause_confidence": lead.cause_confidence,
        "cause_evidence": lead.cause_evidence,
        "severity": lead.severity,
        "incident_ids": [lead.incident_id, *(r["incident_id"] for r in lead.related)],
        "lead_incident_id": lead.incident_id,
    }
