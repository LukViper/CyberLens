from __future__ import annotations

from typing import Any

from cyberlens.redact import mask_secrets
from cyberlens.utility.oom import human
from cyberlens.utility.schema import HealthReport
from cyberlens.utility.system_profile import describe_profile

_LABELS = {
    "killer": "Killed by",
    "boot_id": "Boot ID",
    "trigger": "Triggered by",
    "trigger_pid": "Trigger PID",
    "victim": "Victim",
    "victim_pid": "Victim PID",
    "victim_oom_score_adj": "Victim oom_score_adj",
    "constraint": "Constraint",
    "limited_cgroup": "Limited cgroup",
    "victim_cgroup": "Victim cgroup",
    "xid": "Xid",
    "pid": "PID",
    "task_pid": "Task PID",
    "compressed_swap_ram_mib": "RAM used by compressed swap",
    "merged_duplicates": "Duplicate reports merged",
}
_CONSTRAINTS = {"global_oom": "global_oom (whole system)", "cgroup": "cgroup (memory limit)", "memory_pressure": "memory pressure"}
_HIDDEN = {"top_memory_users", "likely_contributor", "trace_line", "platform_request_failure", "driver_out_of_memory", "logged_version_line", "time"}


def _mib(value: Any) -> str:
    return human(int(value) * 1024) if isinstance(value, (int, float)) else str(value)


def fact_rows(facts: dict[str, Any]) -> list[tuple[str, str]]:
    """Flatten parsed facts into label/value pairs for display."""
    rows: list[tuple[str, str]] = []
    for key, value in (facts or {}).items():
        if key in _HIDDEN or key == "swap_free_kib" or value in (None, "", []):
            continue
        if key == "swap_total_kib":
            free = facts.get("swap_free_kib")
            rows.append(("Swap at kill", f"{human(free)} free of {human(value)}" if value else "none configured"))
            continue
        label = _LABELS.get(key) or key.removesuffix("_mib").replace("_", " ").capitalize().replace("Ram", "RAM").replace(" ram", " RAM")
        if key.endswith("_mib"):
            text = _mib(value)
        elif key == "constraint":
            text = _CONSTRAINTS.get(value, str(value))
        elif isinstance(value, bool):
            text = "yes" if value else "no"
        elif isinstance(value, list):
            text = ", ".join(str(v) for v in value)
        else:
            text = str(value)
        rows.append((label, mask_secrets(text)))
    return rows


def memory_rows(facts: dict[str, Any]) -> list[dict[str, str]]:
    rows = []
    for u in (facts or {}).get("top_memory_users") or []:
        note = "command line unknown" if u.get("unidentified") else (f"from {u['identified_by']}" if u.get("identified_by") else "")
        rows.append({
            "name": str(u.get("name")),
            "processes": str(u.get("processes")),
            "ram": _mib(u.get("ram_mib")),
            "swap": _mib(u.get("swap_mib")),
            "total": _mib(u.get("total_mib")),
            "share": f"{u.get('share_percent')}%",
            "note": note,
            "cmdline": str(u.get("cmdline") or ""),
        })
    return rows


def culprit_label(item: dict[str, Any]) -> str:
    return "Victim" if item.get("kind") == "oom_kill" else "Culprit"


def cause_line(item: dict[str, Any]) -> str:
    conf = item.get("cause_confidence")
    return f"Cause ({conf}): {item.get('cause') or ''}" if conf else f"Cause: {item.get('cause') or ''}"


def solution_groups(solutions: list[dict[str, Any]]) -> list[tuple[str, list[dict[str, Any]]]]:
    groups: dict[str, list[dict[str, Any]]] = {"Read-only checks": [], "Notes": [], "Changes to the system": [], "References": []}
    for sol in solutions or []:
        if sol.get("source") != "local" or not sol.get("kind"):
            groups["References" if sol.get("source") != "local" else "Changes to the system"].append(sol)
        else:
            groups[{"check": "Read-only checks", "info": "Notes"}.get(sol["kind"], "Changes to the system")].append(sol)
    return [(name, items) for name, items in groups.items() if items]


def incident_lines(inc: dict[str, Any], *, max_evidence: int | None = None) -> list[str]:
    """Plain-text detail shared by the CLI report and the desktop dashboard."""
    facts = inc.get("facts") or {}
    lines = [
        f"{culprit_label(inc)}: {inc.get('culprit') or ''}"
        + (f" · {inc['culprit_version']}" if inc.get("culprit_version") and inc["culprit_version"] not in str(inc.get("culprit")) else ""),
        cause_line(inc),
    ]
    if inc.get("cause_evidence"):
        lines.append(f"Supporting line: {mask_secrets(inc['cause_evidence'])}")
    lines.append(f"Why: {inc.get('why') or ''}")
    if inc.get("first_seen") or inc.get("last_seen"):
        first, last = inc.get("first_seen") or "?", inc.get("last_seen") or "?"
        lines.append(f"Seen: {first}" if first == last else f"Seen: {first} → {last}")
    rows = fact_rows(facts)
    if rows:
        lines += ["", "Facts from the log", *(f"- {k}: {v}" for k, v in rows)]
    mem = memory_rows(facts)
    if mem:
        lines += ["", "Top memory users at kill time"]
        for m in mem:
            note = f" [{m['note']}]" if m["note"] else ""
            lines.append(f"- {m['name']}: {m['total']} ({m['share']}), RAM {m['ram']} + swap {m['swap']}, {m['processes']} proc{note}")
            if m["cmdline"]:
                lines.append(f"    {m['cmdline']}")
    if inc.get("related"):
        lines += ["", "Linked by evidence"]
        lines += [f"- {r.get('incident_id')} {r.get('title')}: {r.get('reason')}" for r in inc["related"]]
    if inc.get("missing"):
        lines += ["", "Missing evidence", *(f"- {m}" for m in inc["missing"])]
    evidence = (inc.get("evidence") or [])[:max_evidence]
    lines += ["", "Evidence", *(f"- {mask_secrets(str(e))}" for e in evidence)] if evidence else ["", "Evidence", "- none"]
    for name, items in solution_groups(inc.get("solutions") or []):
        lines += ["", name]
        for sol in items:
            if sol.get("warning"):
                lines.append(f"- Warning: {sol['warning']}")
                lines.append(f"  {sol.get('text')}")
            else:
                lines.append(f"- {sol.get('text')}")
            if sol.get("command"):
                lines.append(f"    $ {sol['command']}")
            if sol.get("url"):
                lines.append(f"    {sol.get('title') or 'source'}: {sol['url']}")
    return lines


def format_user_report(report: HealthReport) -> str:
    d = report.device
    lines: list[str] = []
    lines.append("CyberLens device health")
    lines.append(f"Status: {report.status}")
    lines.append(f"Scanned: {report.scanned_at}")
    model = " ".join(x for x in (d.manufacturer, d.model) if x) or "unknown device"
    os_label = d.os_pretty or d.os_name or d.platform
    lines.append(f"Device: {model}")
    lines.append(f"OS: {os_label}  version={d.os_version or '?'}  kernel/build={d.kernel_or_build or '?'}")
    if d.bios_version:
        lines.append(f"BIOS: {d.bios_version}" + (f" ({d.bios_date})" if d.bios_date else ""))
    profile = describe_profile(d.system)
    if profile:
        lines.append("System: " + "  ".join(profile))
    if d.components:
        lines.append("Components:")
        for comp in d.components:
            driver = ""
            if comp.driver_name or comp.driver_version:
                driver = f"  driver={comp.driver_name or '?'} {comp.driver_version or ''}".rstrip()
            lines.append(f"  - {comp.category}: {comp.product_name or comp.vendor_name or 'unknown'}{driver}")
    lookback = f"{report.lookback_hours}h" if report.lookback_hours else "provided logs"
    lines.append(
        f"Sources: {', '.join(report.sources_read) or 'none'}  records={report.records_examined}  lookback={lookback}"
    )
    lines.append(f"Web lookup: {'on' if report.online else 'off'}")
    lines.append("")
    if report.primary_problem:
        problem = report.primary_problem
        lines.append("Identified problem")
        lines.append(f"  {problem.get('title')}")
        lines.append(f"  {culprit_label(problem)}: {problem.get('culprit')}")
        lines.append(f"  {cause_line(problem)}")
        ids = ", ".join(problem.get("incident_ids") or [])
        if len(problem.get("incident_ids") or []) > 1:
            lines.append(f"  Related findings: {ids}")
        lines.append("")
    if not report.incidents:
        lines.append("No crash or discrepancy signatures were found in the logs that were readable.")
    else:
        lines.append(f"Found {len(report.incidents)} issue(s).")
        lines.append("")
        for inc in report.incidents:
            lines.append("=" * 72)
            lines.append(f"[{inc.incident_id}] {inc.severity.upper()}  {inc.title}  count={inc.count}")
            lines.extend(incident_lines(inc.to_dict(), max_evidence=8))
            lines.append("")
            lines.append(f"Search: {inc.search_query}")
            lines.append("")
    if report.warnings:
        lines.append("Warnings:")
        for warning in report.warnings:
            lines.append(f"  - {mask_secrets(warning)}")
    return "\n".join(lines).rstrip() + "\n"
