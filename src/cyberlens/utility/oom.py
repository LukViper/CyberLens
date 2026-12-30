"""Parse Linux out-of-memory kill blocks and rank the processes that used memory."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from cyberlens.utility.schema import LogRecord

# (boot_id, pid, comm, timestamp) -> {"cmdline": [...], "exe": str, "cgroup": str, "source": str}
ProcessLookup = Callable[[str | None, int, str, str | None], "dict[str, Any] | None"]

_TRIGGER = re.compile(r"(\S(?:.*?)) invoked oom-killer(?::\s*(.*))?$")
_CPU = re.compile(r"\bCPU:\s*\d+\s+(?:UID:\s*\d+\s+)?PID:\s*(\d+)\s+Comm:\s*(.+?)(?:\s+(?:Not tainted|Tainted)\b.*)?$")
_FREE_SWAP = re.compile(r"Free swap\s*=\s*(\d+)\s*kB")
_TOTAL_SWAP = re.compile(r"Total swap\s*=\s*(\d+)\s*kB")
_RAM = re.compile(r"(\d+) pages RAM\b")
_PAGE = re.compile(r"\d+\*(\d+)kB")
_MEMCG_USAGE = re.compile(r"memory: usage (\d+)kB, limit (\d+)kB")
_OOM_KILL = re.compile(r"oom-kill:\s*(constraint=.*)$")
_KILLED = re.compile(r"((?:Memory cgroup )?out of memory(?: \(oom_kill_allocating_task\))?(?: for [^:]+)?):\s*Kill(?:ed)? process (\d+) \((.+?)\)\s*(.*)$", re.I)
_NO_KILL = re.compile(r"Out of memory and no killable processes", re.I)
_HEADER = re.compile(r"\[\s*pid\s*\]\s+(.*\bname)\s*$")
_ROW = re.compile(r"\[\s*(\d+)\]\s+(.*)$")
_UNIT_OOM = re.compile(r"(\S+\.(?:scope|service|slice|mount|socket)):\s*(?:The kernel OOM killer killed|A process of this unit has been killed by the OOM killer)")
_OOMD = re.compile(r"Killed (/\S+) due to (memory pressure|memory used|swap used).*")
_OOMD_UNIT = re.compile(r"(\S+\.(?:scope|service|slice)):\s*systemd-oomd killed (\d+) process")
_PREFIX = re.compile(
    r"^(?:(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\S+)\s+)?"
    r"(?:\S+\s+)?(?:kernel|systemd|systemd-oomd)(?:\[\d+\])?:\s*"
)
_DMESG = re.compile(r"^(?:<\d+>)?\[\s*(?:\d+\.\d+|[A-Z][a-z]{2} [A-Z][a-z]{2} .*?\d{4})\]\s*")

MERGE_SECONDS = 10.0
BLOCK_SECONDS = 30.0
TOP_USERS = 8


def body(message: str) -> str:
    """Strip syslog, journal, and dmesg prefixes from a log line."""
    text = _PREFIX.sub("", message.strip(), count=1)
    return _DMESG.sub("", text, count=1).strip()


def epoch(ts: str | None) -> float | None:
    if not ts:
        return None
    text = ts.replace("Z", "+00:00")
    # Windows writes seven fractional digits, which Python 3.10 rejects.
    text = re.sub(r"(\.\d{6})\d+", r"\1", text)
    text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
    try:
        stamp = datetime.fromisoformat(text)
    except ValueError:
        return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.timestamp()


def same_boot(a: str | None, b: str | None) -> bool:
    return not a or not b or a.replace("-", "") == b.replace("-", "")


def near(a: str | None, b: str | None, seconds: float) -> bool:
    ta, tb = epoch(a), epoch(b)
    if ta is None or tb is None:
        return ta is None and tb is None
    return abs(ta - tb) <= seconds


# ---------------------------------------------------------------- redaction

_SECRET_NAME = r"[\w.-]*(?:pass(?:word|wd|phrase)|pwd|secret|token|api[_-]?key|apikey|(?<![a-z])auth(?!or)|credential|private[_-]?key|access[_-]?key|session[_-]?id|cookie|bearer)[\w.-]*"
_ASSIGN = re.compile(rf"(?i)((?:^|[\s?&;,])-{{0,2}}{_SECRET_NAME}\s*[=:]\s*)([^\s&;,]+)")
_FLAG = re.compile(rf"(?i)^--?{_SECRET_NAME}$")
_URL_CRED = re.compile(r"(\w+://)[^/\s:@]+(?::[^/\s@]*)?@")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
_KNOWN_KEY = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|gsk_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_\w{16,}|xox[abpr]-[\w-]{10,}|AKIA[0-9A-Z]{16}|AIza[\w-]{30,}|eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*)")
_OPAQUE = re.compile(r"(?<![\w/.-])(?=[A-Za-z0-9_+=-]*\d)(?=[A-Za-z0-9_+=-]*[A-Za-z])[A-Za-z0-9_+=]{32,}(?![\w/.-])")
MASK = "[redacted]"


def redact_text(text: str) -> str:
    text = _URL_CRED.sub(rf"\1{MASK}@", text)
    text = _BEARER.sub(rf"\1 {MASK}", text)
    text = _ASSIGN.sub(rf"\1{MASK}", text)
    text = _KNOWN_KEY.sub(MASK, text)
    return _OPAQUE.sub(MASK, text)


def redact_cmdline(argv: list[str]) -> list[str]:
    out: list[str] = []
    hide_next = False
    exe = os.path.basename(argv[0]) if argv else ""
    for arg in argv:
        if hide_next:
            out.append(MASK)
            hide_next = False
            continue
        if _FLAG.match(arg) or (exe in {"redis-cli", "sshpass"} and arg in {"-a", "-p"}):
            out.append(arg)
            hide_next = True
            continue
        if exe.startswith(("mysql", "mariadb")) and re.match(r"^-p.+", arg):
            out.append("-p" + MASK)
            continue
        out.append(redact_text(arg))
    return out


# ---------------------------------------------------------------- identity

_GENERIC = re.compile(
    r"^(?:MainThread|main|main-thread|Thread.*|thread.*|node|nodejs|java|python[\d.]*|ruby|perl|php[\d.]*|bun|deno|"
    r"electron|dotnet|mono|bash|sh|zsh|Web Content|Isolated Web Co|Isolated Servic|WebExtensions|RDD Process|"
    r"Privileged Cont|Socket Process|Utility Process|CrRendererMain|CrBrowserMain|Chrome_ChildIOT|tokio-runtime-w.*|"
    r"worker.*|exe|AppRun|ld-linux.*)$"
)
_INTERPRETER = re.compile(r"^(?:node|nodejs|java|python[\d.]*|ruby|perl|php[\d.]*|bun|deno|dotnet|mono|bash|sh|zsh)$")
_VALUE_FLAGS = {"-cp", "-classpath", "--class-path", "-r", "--require", "--import", "-W", "-X", "--loader", "-p", "--module-path"}


def is_generic(name: str) -> bool:
    return bool(_GENERIC.match(name))


def _short(path: str) -> str:
    parts = [p for p in path.replace("\\", "/").split("/") if p]
    if not parts:
        return path
    if "node_modules" in parts:
        i = len(parts) - 1 - parts[::-1].index("node_modules")
        if i + 1 < len(parts):
            pkg = parts[i + 1]
            if pkg.startswith("@") and i + 2 < len(parts):
                pkg = f"{pkg}/{parts[i + 2]}"
            return pkg
    base = parts[-1]
    if re.fullmatch(r"(?:index|main|server|app|cli|__main__|run|start)(?:\.\w+)?", base) and len(parts) > 1:
        parents = [p for p in parts[:-1] if p not in {"dist", "build", "src", "lib", "bin", "out"}]
        if parents:
            return f"{parents[-1]}/{base}"
    return base


def name_from_cmdline(argv: list[str]) -> str | None:
    if not argv:
        return None
    exe = os.path.basename(argv[0]).rstrip(":")
    if not _INTERPRETER.match(exe):
        return exe or None
    args = argv[1:]
    i = 0
    while i < len(args):
        arg = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if arg == "-jar" and nxt:
            return f"{exe}: {os.path.basename(nxt)}"
        if arg == "-m" and nxt and exe.startswith("python"):
            return f"{exe}: {nxt}"
        if arg in {"-c", "-e", "--eval"}:
            return exe
        if arg in _VALUE_FLAGS:
            i += 2
            continue
        if arg.startswith("-") or (exe in {"bun", "deno"} and arg == "run"):
            i += 1
            continue
        return f"{exe}: {_short(arg)}"
    return exe


def name_from_cgroup(cgroup: str | None) -> str | None:
    if not cgroup:
        return None
    unit = cgroup.rstrip("/").rsplit("/", 1)[-1]
    unit = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), unit)
    m = re.match(r"^(docker|libpod|crio|cri-containerd)-([0-9a-f]{12})[0-9a-f]*\.scope$", unit)
    if m:
        return f"{m.group(1)} container {m.group(2)}"
    if re.search(r"/docker/[0-9a-f]{12}", cgroup):
        return f"docker container {unit[:12]}"
    if re.match(r"^(?:session-|user@|user-|init\.scope|vte-spawn-|tmux-spawn-|run-|dbus-:)", unit) or unit.endswith(".slice"):
        return None
    m = re.match(r"^(?:app|snap)[.-](.+?)(?:@[\w.-]+)?(?:-(?:\d+|[0-9a-f-]{8,}))?\.(?:scope|service)$", unit)
    if m:
        name = re.sub(r"^(?:flatpak|gnome|kde|glib)-", "", m.group(1))
        return re.sub(r"@autostart$", "", name) or None
    m = re.match(r"^(.+?)\.(?:service|scope)$", unit)
    return m.group(1) if m else None


def live_process_lookup(root: Path = Path("/")) -> ProcessLookup | None:
    """Look up processes from this boot that were already running at kill time."""

    def read(rel: str) -> str:
        try:
            return (root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    boot = read("proc/sys/kernel/random/boot_id").strip().replace("-", "")
    m = re.search(r"^btime (\d+)", read("proc/stat"), re.M)
    if not boot or not m:
        return None
    btime = int(m.group(1))
    try:
        ticks = os.sysconf("SC_CLK_TCK")
    except (AttributeError, ValueError, OSError):
        ticks = 100

    def lookup(boot_id: str | None, pid: int, comm: str, ts: str | None) -> dict[str, Any] | None:
        when = epoch(ts)
        if not boot_id or when is None or not same_boot(boot, boot_id):
            return None
        stat = read(f"proc/{pid}/stat")
        if ")" not in stat:
            return None
        fields = stat.rsplit(")", 1)[1].split()
        try:
            started = btime + int(fields[19]) / ticks
        except (IndexError, ValueError):
            return None
        if started > when + 1 or read(f"proc/{pid}/comm").strip() != comm:
            return None
        argv = [a for a in read(f"proc/{pid}/cmdline").split("\0") if a]
        if len(argv) == 1 and " " in argv[0]:
            argv = argv[0].split()
        cgroup = next((ln.split(":", 2)[2] for ln in read(f"proc/{pid}/cgroup").splitlines() if ln.startswith("0::")), None)
        try:
            exe = os.readlink(root / f"proc/{pid}/exe")
        except OSError:
            exe = None
        return {"cmdline": argv, "exe": exe, "cgroup": cgroup, "source": "still running"}

    return lookup


def coredump_lookup(records: list[LogRecord]) -> ProcessLookup | None:
    dumps: dict[int, list[tuple[LogRecord, str]]] = {}
    for rec in records:
        m = re.search(r"coredump: pid=(\d+) sig=\S+ exe=(\S+)", rec.message or "")
        if m and m.group(2) != "unknown":
            dumps.setdefault(int(m.group(1)), []).append((rec, m.group(2)))
    if not dumps:
        return None

    def lookup(boot_id: str | None, pid: int, comm: str, ts: str | None) -> dict[str, Any] | None:
        when = epoch(ts)
        for rec, exe in dumps.get(pid, []):
            crashed = epoch(rec.timestamp)
            # A process in the table was alive then, so its dump must come later.
            if when is not None and crashed is not None and 0 <= crashed - when <= 3600 and same_boot(boot_id, rec.boot_id):
                return {"exe": exe, "source": "later core dump"}
        return None

    return lookup


def chain_lookups(*lookups: ProcessLookup | None) -> ProcessLookup | None:
    active = [fn for fn in lookups if fn]
    if not active:
        return None

    def lookup(boot_id: str | None, pid: int, comm: str, ts: str | None) -> dict[str, Any] | None:
        for fn in active:
            found = fn(boot_id, pid, comm, ts)
            if found:
                return found
        return None

    return lookup


def identify(comm: str, info: dict[str, Any] | None) -> tuple[str, str | None, str | None]:
    """Return (display name, how it was identified, redacted command line)."""
    info = info or {}
    argv = redact_cmdline([str(a) for a in info.get("cmdline") or []])
    cmdline = " ".join(argv)[:300] or None
    if not is_generic(comm):
        return comm, None, cmdline
    exe = info.get("exe")
    first = os.path.basename(argv[0]) if argv else ""
    if exe and (not argv or (is_generic(first) and not _INTERPRETER.match(first))):
        argv = [os.path.basename(str(exe).replace(" (deleted)", "")), *argv[1:]]
    name = name_from_cmdline(argv)
    if name and not is_generic(name):
        return redact_text(name), "command line", cmdline
    group = name_from_cgroup(info.get("cgroup"))
    if group:
        return f"{group} ({name or comm})", "cgroup", cmdline
    if name and name != comm:
        return name, "command line", cmdline
    return comm, None, cmdline


# ---------------------------------------------------------------- parsing


@dataclass
class OomEvent:
    boot_id: str | None = None
    timestamp: str | None = None
    killer: str = "kernel"
    trigger: str | None = None
    trigger_pid: int | None = None
    gfp_mask: str | None = None
    order: int | None = None
    victim: str | None = None
    victim_pid: int | None = None
    victim_uid: int | None = None
    victim_rss_kb: int | None = None
    victim_oom_score_adj: int | None = None
    constraint: str | None = None
    constraint_raw: str | None = None
    oom_memcg: str | None = None
    task_memcg: str | None = None
    memcg_usage_kb: int | None = None
    memcg_limit_kb: int | None = None
    swap_free_kb: int | None = None
    swap_total_kb: int | None = None
    ram_total_kb: int | None = None
    compressed_swap_kb: int | None = None
    shmem_kb: int | None = None
    page_kb: int = 4
    tasks: list[dict[str, Any]] = field(default_factory=list)
    units: list[str] = field(default_factory=list)
    lines: dict[str, str] = field(default_factory=dict)
    merged: int = 0
    killed: bool = False


def _kb(pattern: str, text: str) -> int | None:
    m = re.search(pattern, text)
    return int(m.group(1)) if m else None


def _parse_row(columns: list[str], pid: int, rest: str, page_kb: int) -> dict[str, Any] | None:
    parts = rest.split(None, len(columns))
    if len(parts) <= len(columns):
        return None
    try:
        values = dict(zip(columns, (int(p) for p in parts[: len(columns)])))
    except ValueError:
        return None
    if "rss" not in values:
        return None
    return {
        "pid": values.get("tgid", pid),
        "uid": values.get("uid"),
        "name": parts[len(columns)].strip(),
        "ram_kb": values["rss"] * page_kb,
        "swap_kb": values.get("swapents", 0) * page_kb,
        "oom_score_adj": values.get("oom_score_adj"),
    }


_LEGACY_COLUMNS = ["uid", "tgid", "total_vm", "rss", "pgtables_bytes", "swapents", "oom_score_adj"]
_MODERN_COLUMNS = ["uid", "tgid", "total_vm", "rss", "rss_anon", "rss_file", "rss_shmem", "pgtables_bytes", "swapents", "oom_score_adj"]


def _apply_oom_kill(ev: OomEvent, text: str) -> None:
    fields: dict[str, str] = {}
    flags: set[str] = set()
    for part in re.split(r",(?=[\w]+=|global_oom)", text):
        if "=" in part:
            k, v = part.split("=", 1)
            fields[k.strip()] = v.strip()
        else:
            flags.add(part.strip())
    raw = fields.get("constraint")
    ev.constraint_raw = raw
    ev.oom_memcg = fields.get("oom_memcg")
    ev.task_memcg = fields.get("task_memcg")
    if raw == "CONSTRAINT_MEMCG" or ev.oom_memcg:
        ev.constraint = "cgroup"
    elif "global_oom" in flags or raw == "CONSTRAINT_NONE":
        ev.constraint = "global_oom"
    elif raw:
        ev.constraint = raw.replace("CONSTRAINT_", "").lower()
    ev.victim = fields.get("task") or ev.victim
    if fields.get("pid", "").isdigit():
        ev.victim_pid = int(fields["pid"])
    if fields.get("uid", "").isdigit():
        ev.victim_uid = int(fields["uid"])


def _apply_killed(ev: OomEvent, m: re.Match[str]) -> None:
    label, pid, name, rest = m.group(1) or "", int(m.group(2)), m.group(3), m.group(4)
    ev.victim_pid, ev.victim, ev.killed = pid, name, True
    if "cgroup" in label.lower():
        ev.constraint = "cgroup"
    elif "cpuset" in label.lower():
        ev.constraint = ev.constraint or "cpuset"
    parts = [_kb(rf"{k}:(\d+)kB", rest) for k in ("anon-rss", "file-rss", "shmem-rss")]
    if any(p is not None for p in parts):
        ev.victim_rss_kb = sum(p or 0 for p in parts)
    uid = _kb(r"UID:(\d+)", rest)
    if uid is not None:
        ev.victim_uid = uid
    adj = re.search(r"oom_score_adj:(-?\d+)", rest)
    if adj:
        ev.victim_oom_score_adj = int(adj.group(1))


def _same_kill(a: OomEvent, b: OomEvent) -> bool:
    if not same_boot(a.boot_id, b.boot_id) or not near(a.timestamp, b.timestamp, MERGE_SECONDS):
        return False
    if a.victim_pid is not None and b.victim_pid is not None:
        return a.victim_pid == b.victim_pid
    if a.killer != b.killer:
        return False
    if a.killer == "systemd-oomd":
        return (a.oom_memcg or "").rsplit("/", 1)[-1] == (b.oom_memcg or "").rsplit("/", 1)[-1]
    # A fragment with no victim belongs to the one kill logged at that moment.
    return epoch(a.timestamp) is not None


def _richness(ev: OomEvent) -> int:
    return len(ev.lines) + (10 if ev.tasks else 0) + (5 if ev.killed else 0)


def _merge(events: list[OomEvent]) -> list[OomEvent]:
    out: list[OomEvent] = []
    # Place complete events first so fragments attach to them.
    for ev in sorted(events, key=_richness, reverse=True):
        target = next((t for t in out if _same_kill(t, ev)), None)
        if target is None:
            out.append(ev)
            continue
        target.merged += 1
        for name, value in vars(ev).items():
            if name in {"lines", "units", "merged", "page_kb"}:
                continue
            if getattr(target, name) in (None, [], False) and value not in (None, [], False):
                setattr(target, name, value)
        for k, v in ev.lines.items():
            target.lines.setdefault(k, v)
        target.units.extend(u for u in ev.units if u not in target.units)
    return sorted(out, key=lambda e: epoch(e.timestamp) or 0.0)


def parse_oom_events(records: list[LogRecord]) -> list[OomEvent]:
    events: list[OomEvent] = []
    unit_notes: list[tuple[LogRecord, str, str]] = []
    ev: OomEvent | None = None
    columns: list[str] | None = None
    in_table = False

    def close() -> None:
        nonlocal ev, columns, in_table
        if ev is not None:
            events.append(ev)
        ev, columns, in_table = None, None, False

    def start(rec: LogRecord) -> OomEvent:
        close()
        return OomEvent(boot_id=rec.boot_id, timestamp=rec.timestamp)

    for rec in records:
        message = rec.message or ""
        if ev is None and not any(k in message for k in ("oom", "OOM", "emory", "Killed /", "Tasks state")):
            continue
        line = body(message)
        snippet = line[:400]

        m = _UNIT_OOM.search(line)
        if m:
            unit_notes.append((rec, m.group(1), snippet))
            continue
        m = _OOMD.search(line) or _OOMD_UNIT.search(line)
        if m:
            other = OomEvent(boot_id=rec.boot_id, timestamp=rec.timestamp, killer="systemd-oomd",
                             constraint="memory_pressure", oom_memcg=m.group(1), killed=True)
            other.victim = name_from_cgroup(m.group(1)) or m.group(1).rsplit("/", 1)[-1]
            other.lines["kill" if m.re is _OOMD else "unit"] = snippet
            other.units.append(m.group(1).rsplit("/", 1)[-1])
            events.append(other)
            continue

        if ev is not None and (not same_boot(ev.boot_id, rec.boot_id) or not near(ev.timestamp, rec.timestamp, BLOCK_SECONDS)):
            close()

        m = _TRIGGER.search(line)
        if m:
            ev = start(rec)
            ev.trigger = m.group(1).strip()
            rest = m.group(2) or ""
            g = re.search(r"gfp_mask=([^,]+)", rest)
            ev.gfp_mask = g.group(1) if g else None
            ev.order = _kb(r"order=(-?\d+)", rest)
            ev.lines["trigger"] = snippet
            continue

        m = _OOM_KILL.search(line)
        if m:
            if ev is None or "constraint" in ev.lines or ev.killed:
                ev = start(rec)
            _apply_oom_kill(ev, m.group(1))
            ev.lines["constraint"] = snippet
            in_table = False
            continue

        m = _KILLED.search(line)
        if m:
            pid = int(m.group(2))
            if ev is None or ev.killed or (ev.victim_pid is not None and ev.victim_pid != pid):
                prev = ev
                ev = start(rec)
                if prev is not None and prev.killed and prev.tasks:
                    # oom.group kills several processes after one table.
                    for name in ("trigger", "trigger_pid", "constraint", "constraint_raw", "oom_memcg",
                                 "swap_free_kb", "swap_total_kb", "ram_total_kb", "page_kb", "tasks"):
                        setattr(ev, name, getattr(prev, name))
                    ev.lines.update({k: v for k, v in prev.lines.items() if k in {"trigger", "swap_free", "swap_total"}})
            _apply_killed(ev, m)
            ev.lines["kill"] = snippet
            ev.timestamp = rec.timestamp or ev.timestamp
            in_table = False
            continue

        if _NO_KILL.search(line):
            if ev is None or ev.killed:
                ev = start(rec)
            ev.lines["kill"] = snippet
            close()
            continue

        if "Tasks state (memory values in pages)" in line:
            if ev is None or ev.killed:
                ev = start(rec)
            in_table = True
            continue

        if ev is None or ev.killed:
            continue

        m = _HEADER.search(line)
        if m:
            columns = m.group(1).split()[:-1]
            in_table = True
            continue
        if in_table:
            m = _ROW.match(line)
            if m:
                cols = columns
                if cols is None:
                    nums = 0
                    for tok in m.group(2).split():
                        if not re.fullmatch(r"-?\d+", tok):
                            break
                        nums += 1
                    cols = _MODERN_COLUMNS if nums >= 10 else _LEGACY_COLUMNS
                row = _parse_row(cols, int(m.group(1)), m.group(2), ev.page_kb)
                if row:
                    ev.tasks.append(row)
            continue

        if ev.trigger_pid is None and "trigger" in ev.lines:
            m = _CPU.search(line)
            if m:
                ev.trigger_pid = int(m.group(1))
                continue
        m = _FREE_SWAP.search(line)
        if m:
            ev.swap_free_kb = int(m.group(1))
            ev.lines["swap_free"] = snippet
            continue
        m = _TOTAL_SWAP.search(line)
        if m:
            ev.swap_total_kb = int(m.group(1))
            ev.lines["swap_total"] = snippet
            continue
        m = _RAM.search(line)
        if m:
            ev.ram_total_kb = int(m.group(1)) * ev.page_kb
            continue
        m = _MEMCG_USAGE.match(line)
        if m:
            ev.memcg_usage_kb, ev.memcg_limit_kb = int(m.group(1)), int(m.group(2))
            ev.lines["memcg"] = snippet
            continue
        if line.startswith("Node "):
            m = _PAGE.search(line)
            if m:
                ev.page_kb = int(m.group(1)) or 4
                continue
            z = _kb(r"\bzspages:(\d+)kB", line)
            if z is not None:
                ev.compressed_swap_kb = (ev.compressed_swap_kb or 0) + z
            s = _kb(r"\bshmem:(\d+)kB", line)
            if s is not None:
                ev.shmem_kb = (ev.shmem_kb or 0) + s
    close()

    merged = _merge([e for e in events if e.lines])
    for rec, unit, snippet in unit_notes:
        candidates = [e for e in merged if e.killer == "kernel" and same_boot(e.boot_id, rec.boot_id)
                      and near(e.timestamp, rec.timestamp, MERGE_SECONDS)]
        norm = re.sub(r"\\x([0-9a-fA-F]{2})", lambda x: chr(int(x.group(1), 16)), unit)
        target = next((e for e in candidates if norm in (e.task_memcg or "").split("/")), None)
        if target is None and len(candidates) == 1 and not candidates[0].task_memcg:
            target = candidates[0]
        if target is not None:
            if norm not in target.units:
                target.units.append(norm)
            target.lines.setdefault("unit", snippet)
            target.merged += 1
    return merged


# ---------------------------------------------------------------- ranking


def _mb(kb: int | None) -> int | None:
    return None if kb is None else round(kb / 1024)


def human(kb: int | None) -> str:
    if kb is None:
        return "unknown"
    if kb < 1024:
        return f"{kb} KiB"
    if kb < 1024 * 1024:
        return f"{kb / 1024:.0f} MiB"
    return f"{kb / 1024 / 1024:.1f} GiB"


def _info(ev: OomEvent, pid: int, comm: str, lookup: ProcessLookup | None) -> dict[str, Any] | None:
    if pid == ev.victim_pid:
        return {"cgroup": ev.task_memcg, "source": "oom-kill line"} if ev.task_memcg else None
    return lookup(ev.boot_id, pid, comm, ev.timestamp) if lookup else None


def rank_memory_users(ev: OomEvent, lookup: ProcessLookup | None = None) -> list[dict[str, Any]]:
    groups: dict[str, dict[str, Any]] = {}
    for task in ev.tasks:
        info = _info(ev, task["pid"], task["name"], lookup)
        name, how, cmdline = identify(task["name"], info)
        g = groups.setdefault(name, {"name": name, "processes": 0, "ram_kb": 0, "swap_kb": 0,
                                     "comms": [], "largest": (-1, None), "how": how, "cmdline": None, "source": None})
        g["processes"] += 1
        g["ram_kb"] += task["ram_kb"]
        g["swap_kb"] += task["swap_kb"]
        if task["name"] not in g["comms"]:
            g["comms"].append(task["name"])
        size = task["ram_kb"] + task["swap_kb"]
        if size > g["largest"][0]:
            g["largest"] = (size, task["pid"])
            if cmdline:
                g["cmdline"] = cmdline
        if how and info:
            g["how"], g["source"] = how, info.get("source")
    total = sum(g["ram_kb"] + g["swap_kb"] for g in groups.values()) or 1
    ranked = sorted(groups.values(), key=lambda g: g["ram_kb"] + g["swap_kb"], reverse=True)
    out = []
    for g in ranked:
        used = g["ram_kb"] + g["swap_kb"]
        row: dict[str, Any] = {
            "name": g["name"],
            "processes": g["processes"],
            "ram_mib": _mb(g["ram_kb"]),
            "swap_mib": _mb(g["swap_kb"]),
            "total_mib": _mb(used),
            "share_percent": round(100 * used / total),
            "largest_pid": g["largest"][1],
        }
        if g["how"]:
            row["identified_by"] = g["how"] + (f" ({g['source']})" if g["source"] else "")
            row["kernel_names"] = g["comms"]
        if g["cmdline"]:
            row["cmdline"] = g["cmdline"]
        if is_generic(g["name"]):
            row["unidentified"] = True
        out.append(row)
    return out


def oom_facts(ev: OomEvent, lookup: ProcessLookup | None = None) -> dict[str, Any]:
    ranked = rank_memory_users(ev, lookup)
    victim_name = ev.victim
    if ev.victim and ev.victim_pid is not None:
        victim_name = identify(ev.victim, _info(ev, ev.victim_pid, ev.victim, lookup))[0]
    facts: dict[str, Any] = {
        "killer": ev.killer,
        "boot_id": ev.boot_id,
        "time": ev.timestamp,
        "trigger": ev.trigger,
        "trigger_pid": ev.trigger_pid,
        "victim": victim_name,
        "victim_pid": ev.victim_pid,
        "victim_ram_mib": _mb(ev.victim_rss_kb),
        "victim_oom_score_adj": ev.victim_oom_score_adj,
        "constraint": ev.constraint,
        "limited_cgroup": ev.oom_memcg,
        "victim_cgroup": ev.task_memcg,
        "cgroup_usage_mib": _mb(ev.memcg_usage_kb),
        "cgroup_limit_mib": _mb(ev.memcg_limit_kb),
        "ram_total_mib": _mb(ev.ram_total_kb),
        "swap_free_kib": ev.swap_free_kb,
        "swap_total_kib": ev.swap_total_kb,
        "shared_memory_mib": _mb(ev.shmem_kb),
        "compressed_swap_ram_mib": _mb(ev.compressed_swap_kb) if ev.compressed_swap_kb else None,
        "affected_units": ev.units or None,
        "processes_in_table": len(ev.tasks) or None,
        "top_memory_users": ranked[:TOP_USERS] or None,
        "merged_duplicates": ev.merged or None,
    }
    return {k: v for k, v in facts.items() if v is not None}


def oom_evidence(ev: OomEvent) -> list[str]:
    order = ("kill", "constraint", "trigger", "swap_free", "swap_total", "memcg", "unit")
    return [ev.lines[k] for k in order if k in ev.lines]
