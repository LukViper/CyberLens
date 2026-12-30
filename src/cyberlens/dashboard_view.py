"""Plain-language presentation shared by the desktop and browser dashboards."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from cyberlens.redact import mask_secrets
from cyberlens.utility.oom import epoch, human
from cyberlens.utility.report import culprit_label, fact_rows, incident_lines, memory_rows, solution_groups
from cyberlens.utility.system_profile import describe_profile

RANGES = [(12, "Last 12 hours"), (24, "Last 24 hours"), (48, "Last 2 days"), (168, "Last 7 days")]
PROVIDER_NAMES = {
    "openai": "OpenAI",
    "openrouter": "OpenRouter",
    "groq": "Groq",
    "ollama": "Ollama (on this computer)",
    "anthropic": "Anthropic",
    "custom": "Custom",
}
CONFIDENCE = {
    "confirmed": ("Confirmed", "The logs state this cause directly."),
    "likely": ("Likely", "The logs point to this cause but do not prove it."),
    "unknown": ("Cause unknown", "The logs show what happened but not why."),
}
STEP_GROUPS = {
    "Read-only checks": ("Check first", "Start with these. They look at the problem without changing anything."),
    "Notes": ("Good to know", ""),
    "Changes to the system": ("Then try a fix", "These change your system. Read each warning first."),
    "References": ("Look online", ""),
}
QUICK_QUESTIONS = [
    ("What should I do first?", "Help me troubleshoot {title}. What should I do first?"),
    ("Explain this simply", "Explain {title} in simple terms."),
    ("Is this serious?", "How serious is {title}, and can I ignore it?"),
]
_SIGNALS = {
    "SIGSEGV": "invalid memory access",
    "SIGABRT": "stopped itself after an error",
    "SIGBUS": "memory bus error",
    "SIGILL": "illegal instruction",
    "SIGFPE": "arithmetic error",
    "SIGTRAP": "debug trap",
    "SIGKILL": "force-stopped",
}


def _mib(value: Any) -> str:
    return human(int(value) * 1024)


def friendly_time(ts: str | None, now: datetime | None = None) -> str:
    at = epoch(ts)
    if at is None:
        return ""
    # Naive timestamps come from plain logs and are already local.
    naive = not re.search(r"(Z|[+-]\d{2}:?\d{2})$", str(ts))
    when = datetime.fromtimestamp(at, timezone.utc).replace(tzinfo=None) if naive else datetime.fromtimestamp(at)
    now = now or datetime.now()
    clock = when.strftime("%H:%M")
    days = (now.date() - when.date()).days
    if days == 0:
        return f"Today, {clock}"
    if days == 1:
        return f"Yesterday, {clock}"
    return f"{when.day} {when.strftime('%b')}" + (f" {when.year}" if when.year != now.year else "") + f", {clock}"


def _times(count: int) -> str:
    return "once" if count == 1 else f"{count} times"


def _unit_name(unit: str) -> str:
    if unit.startswith("user@"):
        return "User session manager"
    name = re.sub(r"\.(service|scope)$", "", unit)
    name = re.sub(r"@[0-9a-f]{8,}$", "", name)
    return name.rstrip("@") or unit


def friendly_title(inc: dict[str, Any]) -> str:
    kind, title, culprit = inc.get("kind"), str(inc.get("title") or "Problem"), str(inc.get("culprit") or "")
    if kind == "oom_kill" and culprit and culprit != "unknown" and title.startswith("Out of memory"):
        return f"Ran out of memory and closed {culprit}"
    if kind == "app_crash" and title.startswith("Application crash"):
        return f"{culprit} crashed"
    if kind == "service_failed" and title == "Service failed":
        return f"{_unit_name(culprit)} failed"
    if kind == "kernel_alloc_fail":
        return "Memory request from the NVIDIA driver failed" if "NVIDIA" in title else "Kernel memory request failed"
    if kind == "nvidia_driver" and title == "NVIDIA platform request failed":
        return "NVIDIA driver's firmware request failed"
    return title


def _highlights(inc: dict[str, Any]) -> list[tuple[str, str]]:
    f = inc.get("facts") or {}
    out: list[tuple[str, str]] = []
    if inc.get("kind") == "oom_kill":
        if f.get("constraint") == "global_oom":
            out.append(("Affected", "Whole computer"))
        elif f.get("constraint") == "cgroup":
            out.append(("Affected", "One app's memory limit"))
        if f.get("swap_total_kib") == 0:
            out.append(("Swap", "None set up"))
        elif f.get("swap_total_kib"):
            out.append(("Swap left", f"{human(f.get('swap_free_kib'))} of {human(f['swap_total_kib'])}"))
        users = f.get("top_memory_users") or []
        if users:
            out.append(("Biggest user", f"{users[0]['name']} ({_mib(users[0]['total_mib'])})"))
        return out
    for key, label in (("executable", "Program"), ("module_in_trace", "Module"), ("task", "Running at the time"),
                       ("device", "Device"), ("filesystem", "Filesystem"), ("unit", "Service"),
                       ("result", "Result"), ("stop_code", "Stop code"), ("xid", "Error code")):
        if f.get(key) not in (None, ""):
            value = str(f[key])
            out.append((label, value.rsplit("/", 1)[-1] if key == "executable" else value))
    if f.get("signal"):
        out.append(("How it ended", _SIGNALS.get(f["signal"], f["signal"])))
    if inc.get("culprit_version"):
        out.append(("Version", str(inc["culprit_version"])))
    return out[:4]


def incident_view(inc: dict[str, Any], lead_id: str | None = None) -> dict[str, Any]:
    facts = inc.get("facts") or {}
    title = friendly_title(inc)
    count = int(inc.get("count") or 1)
    when = friendly_time(inc.get("last_seen") or inc.get("first_seen"))
    culprit = str(inc.get("culprit") or "")
    meta = [x for x in (when, _times(count) if count > 1 else "") if x]
    subtitle = list(meta)
    if culprit and culprit != "unknown" and culprit.lower() not in title.lower() and _unit_name(culprit).lower() not in title.lower() and inc.get("kind") != "kernel_alloc_fail":
        subtitle.insert(0, culprit)
    conf = inc.get("cause_confidence") or ""
    label, hint = CONFIDENCE.get(conf, ("", ""))
    memory = memory_rows(facts)
    users = facts.get("top_memory_users") or []
    peak = max((u.get("total_mib") or 0 for u in users), default=0) or 1
    for row, u in zip(memory, users):
        row["ram_pct"] = round(100 * (u.get("ram_mib") or 0) / peak, 1)
        row["swap_pct"] = round(100 * (u.get("swap_mib") or 0) / peak, 1)
        n = u.get("processes") or 1
        row["count"] = "1 process" if n == 1 else f"{n} processes"
        if u.get("unidentified"):
            row["note"] = "The log doesn't say which program this was"
    steps = []
    for name, items in solution_groups(inc.get("solutions") or []):
        heading, blurb = STEP_GROUPS[name]
        steps.append({"name": heading, "hint": blurb, "kind": {"Read-only checks": "check", "Notes": "info", "Changes to the system": "change"}.get(name, "link"), "items": items})
    first = friendly_time(inc.get("first_seen"))
    seen = f"{first} to {when}" if first and when and first != when else when
    serious = inc.get("severity") == "crash"
    return {
        "id": inc.get("incident_id"),
        "title": title,
        "subtitle": " · ".join(subtitle),
        "group": "serious" if serious else "minor",
        "severity": "Serious" if serious else "Minor",
        "lead": bool(lead_id) and inc.get("incident_id") == lead_id,
        "seen": " · ".join(x for x in (seen, f"happened {_times(count)}" if count > 1 else "") if x),
        "culprit": f"{culprit_label(inc)}: {culprit}",
        "confidence": conf,
        "confidence_label": label,
        "confidence_hint": hint,
        "cause": mask_secrets(str(inc.get("cause") or "")),
        "why": mask_secrets(str(inc.get("why") or "")),
        "highlights": _highlights(inc),
        "memory": memory,
        "related": [{"id": r.get("incident_id"), "title": r.get("title"), "reason": r.get("reason")} for r in inc.get("related") or []],
        "missing": list(inc.get("missing") or []),
        "steps": steps,
        "support": mask_secrets(str(inc.get("cause_evidence") or "")),
        "facts": fact_rows(facts),
        "evidence": [mask_secrets(str(e)) for e in inc.get("evidence") or []],
        "questions": [{"label": q, "text": t.format(title=f'"{title}"')} for q, t in QUICK_QUESTIONS],
        "text": "\n".join([title, *incident_lines(inc)]),
    }


def report_view(report: dict[str, Any]) -> dict[str, Any]:
    problem = report.get("primary_problem") or {}
    lead = problem.get("lead_incident_id")
    views = [incident_view(i, lead) for i in report.get("incidents") or []]
    titles = {v["id"]: v["title"] for v in views}
    for v in views:
        for r in v["related"]:
            r["title"] = titles.get(r["id"], r["title"])
    views.sort(key=lambda v: (not v["lead"], v["group"] != "serious"))
    serious = sum(v["group"] == "serious" for v in views)
    minor = len(views) - serious
    records = report.get("records_examined") or 0
    hours = report.get("lookback_hours") or 0
    span = dict(RANGES).get(hours, f"Last {hours} hours").lower() if hours else "the supplied logs"
    if not views and not records:
        tone, headline = "warn", "No logs could be read"
        summary = "CyberLens couldn't read any logs, so it can't tell whether there are problems. Check that your account can read system logs, then scan again."
    elif not views:
        tone, headline = "ok", "No problems found"
        summary = f"Nothing in {'the ' if hours else ''}{span} matched a known crash or error. If something still seems wrong, try a longer time range."
    else:
        parts = [f"{serious} serious"] if serious else []
        if minor:
            parts.append(f"{minor} minor")
        tone, headline = ("bad" if serious else "warn"), " and ".join(parts) + (" problem" if len(views) == 1 else " problems")
        summary = f"Found in the {span}." if hours else f"Found in {span}."

    d = report.get("device") or {}
    model = str(d.get("model") or d.get("manufacturer") or "This computer")
    maker = str(d.get("manufacturer") or "")
    device = [("Computer", model if not maker or maker.split()[0][:4].lower() in model.lower() or maker == model else f"{maker} {model}")]
    for label, value in (("System", d.get("os_pretty") or d.get("os_name")), ("Kernel" if d.get("os_family") == "linux" else "Build", d.get("kernel_or_build")),
                         ("Processor", d.get("cpu_model")), ("BIOS", d.get("bios_version"))):
        if value:
            device.append((label, str(value)))
    for line in describe_profile(d.get("system") or {}):
        key, _, value = line.partition(" ")
        device.append((key, value))
    for c in d.get("components") or []:
        driver = " ".join(x for x in (c.get("driver_name"), c.get("driver_version")) if x)
        device.append(("Graphics", f"{c.get('product_name') or c.get('vendor_name') or 'GPU'}" + (f" ({driver})" if driver else "")))
    device.append(("Logs read", f"{records:,} lines from {', '.join(report.get('sources_read') or []) or 'no sources'}"))
    return {
        "tone": tone,
        "headline": headline,
        "summary": summary,
        "scanned": friendly_time(report.get("scanned_at")),
        "device_name": model,
        "device": device,
        "warnings": [mask_secrets(str(w)) for w in report.get("warnings") or []],
        "counts": {"all": len(views), "serious": serious, "minor": minor},
        "incidents": views,
        "lead": lead,
    }


def matches(view: dict[str, Any], group: str = "all", query: str = "") -> bool:
    if group != "all" and view["group"] != group:
        return False
    hay = f"{view['title']} {view['subtitle']} {view['culprit']} {view['cause']}".lower()
    return all(word in hay for word in query.lower().split())
