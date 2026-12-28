from __future__ import annotations

import re
from dataclasses import dataclass, field

_AUDIT_ID = re.compile(r"msg=audit\((?P<id>\d+(?:\.\d+)?:\d+)\)")
_TYPE = re.compile(r"\btype=(?P<type>[A-Z0-9_]+)")
_NODE = re.compile(r"\bnode=(?P<node>\S+)")
_KV = re.compile(r"\b(?P<key>[A-Za-z0-9_]+)=(?P<val>\"[^\"]*\"|\S+)")
_HEX = re.compile(r"^[0-9A-Fa-f]+$")


@dataclass
class AuditRecord:
    audit_id: str
    rec_type: str
    node: str | None
    fields: dict[str, str]
    raw: str


@dataclass
class JoinedAudit:
    audit_id: str
    node: str | None
    command: str
    args: list[str] = field(default_factory=list)
    auid: str | None = None
    uid: str | None = None
    euid: str | None = None
    exe: str | None = None
    comm: str | None = None
    pid: str | None = None
    ppid: str | None = None
    parent_exe: str | None = None
    parent_comm: str | None = None
    line_indexes: list[int] = field(default_factory=list)


def parse_audit_line(line: str) -> AuditRecord | None:
    mid = _AUDIT_ID.search(line)
    if not mid:
        return None
    rec_type = _TYPE.search(line)
    node = _NODE.search(line)
    fields = {m.group("key"): _unquote(m.group("val")) for m in _KV.finditer(line)}
    return AuditRecord(
        audit_id=mid.group("id"),
        rec_type=rec_type.group("type") if rec_type else "",
        node=node.group("node") if node else None,
        fields=fields,
        raw=line,
    )


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1]
    return value


def decode_audit_arg(value: str) -> str:
    """Decode auditd hex-encoded EXECVE arguments; leave ordinary strings alone."""
    raw = _unquote(value)
    if len(raw) >= 2 and len(raw) % 2 == 0 and _HEX.fullmatch(raw):
        try:
            decoded = bytes.fromhex(raw).decode("utf-8", errors="replace")
        except ValueError:
            return raw
        if decoded.isprintable() or any(ch in decoded for ch in " \t/"):
            return decoded
    return raw


def join_audit_lines(lines: list[str]) -> dict[int, JoinedAudit]:
    groups: dict[str, JoinedAudit] = {}
    for idx, line in enumerate(lines):
        rec = parse_audit_line(line)
        if rec is None:
            continue
        joined = groups.get(rec.audit_id)
        if joined is None:
            joined = JoinedAudit(audit_id=rec.audit_id, node=rec.node, command="")
            groups[rec.audit_id] = joined
        joined.line_indexes.append(idx)
        if rec.node and not joined.node:
            joined.node = rec.node
        if rec.fields.get("auid") and not joined.auid:
            joined.auid = rec.fields.get("auid")
        if rec.fields.get("uid") and not joined.uid:
            joined.uid = rec.fields.get("uid")
        if rec.fields.get("euid") and not joined.euid:
            joined.euid = rec.fields.get("euid")
        if rec.fields.get("exe") and not joined.exe:
            joined.exe = rec.fields.get("exe")
        if rec.fields.get("comm") and not joined.comm:
            joined.comm = rec.fields.get("comm")
        if rec.fields.get("pid") and not joined.pid:
            joined.pid = rec.fields.get("pid")
        if rec.fields.get("ppid") and not joined.ppid:
            joined.ppid = rec.fields.get("ppid")
        if rec.rec_type == "SYSCALL":
            joined.auid = rec.fields.get("auid", joined.auid)
            joined.uid = rec.fields.get("uid", joined.uid)
            joined.euid = rec.fields.get("euid", joined.euid)
            joined.exe = rec.fields.get("exe", joined.exe)
            joined.comm = rec.fields.get("comm", joined.comm)
            joined.pid = rec.fields.get("pid", joined.pid)
            joined.ppid = rec.fields.get("ppid", joined.ppid)
        if rec.rec_type == "USER_CMD" and rec.fields.get("cmd"):
            command = decode_audit_arg(rec.fields["cmd"])
            joined.command = command
            joined.args = command.split()
        if rec.rec_type == "EXECVE":
            argc = rec.fields.get("argc")
            args: list[str] = []
            if argc and argc.isdigit():
                for i in range(int(argc)):
                    key = f"a{i}"
                    if key in rec.fields:
                        args.append(decode_audit_arg(rec.fields[key]))
            else:
                i = 0
                while f"a{i}" in rec.fields:
                    args.append(decode_audit_arg(rec.fields[f"a{i}"]))
                    i += 1
            if args:
                joined.args = args
                joined.command = " ".join(args)
    by_pid: dict[tuple[str | None, str], JoinedAudit] = {}
    cmd_by_pid: dict[tuple[str | None, str], str] = {}
    for joined in groups.values():
        if joined.pid:
            by_pid[(joined.node, joined.pid)] = joined
            if joined.command and joined.command != joined.exe:
                cmd_by_pid[(joined.node, joined.pid)] = joined.command
    by_line: dict[int, JoinedAudit] = {}
    for joined in groups.values():
        if joined.pid and (not joined.command or joined.command == joined.exe):
            carried = cmd_by_pid.get((joined.node, joined.pid))
            if carried:
                joined.command = carried
                joined.args = carried.split()
        if not joined.command and joined.exe:
            joined.command = joined.exe
        if joined.ppid:
            parent = by_pid.get((joined.node, joined.ppid))
            if parent is not None and parent is not joined:
                joined.parent_exe = parent.exe
                joined.parent_comm = parent.comm
        for idx in joined.line_indexes:
            by_line[idx] = joined
    return by_line
