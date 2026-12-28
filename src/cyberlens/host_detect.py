from __future__ import annotations

import re

from cyberlens.audit_parse import JoinedAudit
from cyberlens.identity import (
    SERVICE_RISKY,
    basename,
    dest_scope,
    is_interactive_auid,
    is_service_account,
    is_unset_auid,
    parse_scp_target,
    user_name,
)
from cyberlens.log_context import parse_log_context
from cyberlens.schema import AttackHit

MODEL_VERSION = "host-context-v0.3"

_REVERSE_SHELL = (
    re.compile(r"(?i)/dev/tcp/"),
    re.compile(r"(?i)\bbash\s+-i\b"),
    re.compile(r"(?i)\b(?:nc|ncat|netcat)\b[^\n]*\s-e\b"),
    re.compile(r"(?i)socket\.socket|os\.dup2"),
)
_LOG_TAMPER = (
    re.compile(r"(?i)\btruncate\b.+/var/log/"),
    re.compile(r"(?i)\bhistory\s+-c\b"),
    re.compile(r"(?i)(?:>|>>)\s*/var/log/(?:auth|secure|syslog)"),
)
_PERSIST = (
    re.compile(r"(?i)authorized_keys"),
    re.compile(r"(?i)\bchmod\b.+\s/tmp/"),
    re.compile(r"(?i)\bchmod\b.+\bu\+s\b"),
    re.compile(r"(?i)ld\.so\.preload"),
)
_UID0 = (
    re.compile(r"(?i)\buseradd\b.+\s-u\s+0\b"),
    re.compile(r"(?i)\bnew user:.*\bUID=0\b"),
)
_EDITOR_SHELL = re.compile(r"(?i)\b(?:vim|vi|nvim)\b.*-c\s+:?!.*(?:/|\\)(?:ba)?sh\b")
_CRON_TMP = re.compile(r"(?i)\bCRON\[\d+\]:.*\bCMD\s+\(/tmp/")
_AUDIT_STOP = re.compile(
    r"(?i)(?:Stopped Security Auditing Service|SERVICE_STOP\b.*\bauditd\b|"
    r"systemctl\s+stop\s+auditd)"
)
_SU_EXE = re.compile(r'(?i)\bexe="?(?:/usr)?/bin/su"?|\bcomm="su"')
_SUDO_EXE = re.compile(r'(?i)\bexe="?(?:/usr)?/bin/sudo"?')
_ACCT = re.compile(r'\bacct="([^"]+)"')
_SHADOW = re.compile(r"(?i)(?:^|[\s/])(?:cat|less|more|head|tail|cp|dd)\b.+\b(?:/etc/)?(?:shadow|gshadow)\b|/etc/shadow\b")
_BACKUP_PATH = re.compile(r"(?i)(?:^|[\s=])/?(?:backup|var/backups|vault)/")
_STAGING_PATH = re.compile(r"(?i)(?:/dev/shm/|/tmp/\.|/tmp/[^/\s]+)")
_DUMP = re.compile(r"(?i)\bmysqldump\b")
_SCP = re.compile(r"(?i)\bscp\b")
_ALL_DB = re.compile(r"(?i)--all-databases\b")
_OUTPUT = re.compile(r"(?i)(?:^|\s)(?:-r|--result-file)(?:=|\s+)(\S+)")

_ROUTINE_SUDO = re.compile(
    r"(?i)COMMAND=(?:/\S+/)?(?:"
    r"systemctl\s+(?:status|restart)\b|"
    r"journalctl\b|"
    r"apt(?:-get)?\s+update\b|"
    r"tail\b|"
    r"docker\s+ps\b|"
    r"df\b|"
    r"less\s+/var/log/"
    r")"
)
_BACKUP_PARENTS = {"cron", "crond", "anacron", "systemd", "backup", "mysqldump"}
_DROP_TMP = re.compile(r"(?i)\b(?:curl|wget)\b.+\s(?:-o|--output)\s+/tmp/")
_STAGE_ARCHIVE = re.compile(
    r"(?i)\b(?:tar|cp|rsync)\b.+(?:/dev/shm/|/tmp/\.)"
)


def is_routine_sudo(line: str) -> bool:
    if "sudo" not in line.lower() or "COMMAND=" not in line:
        return False
    if _EDITOR_SHELL.search(line) or _UID0[0].search(line):
        return False
    return _ROUTINE_SUDO.search(line) is not None


def _hit(kind: str, field: str, evidence: str, decoded: str, pattern: str, confidence: float = 0.94) -> AttackHit:
    return AttackHit(
        kind=kind,
        field=field,
        evidence=evidence[:180],
        decoded=decoded,
        pattern=pattern,
        confidence=confidence,
    )


def _match_rules(kind: str, text: str, field: str, rules: tuple[re.Pattern[str], ...]) -> AttackHit | None:
    for pat in rules:
        m = pat.search(text)
        if m:
            return _hit(kind, field, m.group(0), text, pat.pattern)
    return None


def _hour(line: str) -> int | None:
    ctx = parse_log_context(line)
    return ctx.timestamp.hour if ctx.timestamp else None


def _service_account_exec(line: str, joined: JoinedAudit | None) -> AttackHit | None:
    uid = joined.uid if joined else None
    user = user_name(uid)
    comm = basename(joined.comm if joined else None) or basename(joined.exe if joined else None)
    if not comm:
        m = re.search(r'comm="([^"]+)"', line)
        comm = (m.group(1) if m else "").lower()
    if not uid:
        m = re.search(r"\buid=(\d+)\b", line)
        uid = m.group(1) if m else None
        user = user_name(uid, user)
    if not is_service_account(uid, user):
        return None
    if comm not in SERVICE_RISKY:
        # Fall back to the decoded command's first token.
        if joined and joined.args:
            comm = basename(joined.args[0])
        if comm not in SERVICE_RISKY:
            return None
    who = user or uid or "service"
    return _hit(
        "service_account_exec",
        "identity",
        f"{who} executed {comm}",
        (joined.command if joined and joined.command else line),
        "service-account-shell-or-interpreter",
        0.95,
    )


def _dump_output(command: str) -> str | None:
    m = _OUTPUT.search(command)
    return m.group(1) if m else None


def _context_exfil(line: str, joined: JoinedAudit | None) -> list[AttackHit]:
    command = (joined.command if joined and joined.command else line)
    hits: list[AttackHit] = []
    auid = joined.auid if joined else None
    uid = joined.uid if joined else None
    parent = basename(joined.parent_comm if joined else None) or basename(joined.parent_exe if joined else None)
    hour = _hour(line)
    interactive = is_interactive_auid(auid)
    scheduled = is_unset_auid(auid) or parent in _BACKUP_PARENTS
    night_backup = hour is not None and hour < 6

    if _DUMP.search(command):
        output = _dump_output(command) or ""
        backupish = bool(_BACKUP_PATH.search(output) or _BACKUP_PATH.search(command))
        staging = bool(_STAGING_PATH.search(output) or _STAGING_PATH.search(command))
        all_db = bool(_ALL_DB.search(command))
        routine = backupish and not all_db and not staging and (scheduled or night_backup) and not interactive
        if not routine and (staging or all_db or interactive or not backupish):
            evidence = (
                f"mysqldump dest={output or 'unknown'} user={user_name(uid) or auid or '?'} "
                f"parent={parent or 'unknown'} interactive={interactive} all_db={all_db}"
            )
            hits.append(_hit("exfiltration", "context", evidence, command, "context-mysqldump", 0.9))

    if _SCP.search(command):
        host, _remote = parse_scp_target(command)
        scope = dest_scope(host)
        src_backup = bool(_BACKUP_PATH.search(command))
        src_staging = bool(_STAGING_PATH.search(command))
        routine = scope == "internal" and src_backup and not src_staging and (scheduled or not interactive)
        if not routine and (scope == "external" or src_staging or (interactive and not src_backup)):
            evidence = (
                f"scp dest={host or 'unknown'} scope={scope} user={user_name(uid) or auid or '?'} "
                f"parent={parent or 'unknown'} interactive={interactive}"
            )
            hits.append(_hit("exfiltration", "context", evidence, command, "context-scp", 0.91))
    return hits


def _audit_account_switch(line: str, joined: JoinedAudit | None) -> list[AttackHit]:
    """Detect service-account su and sudo commands that audit stores as USER_CMD."""
    hits: list[AttackHit] = []
    uid = (joined.uid if joined else None) or None
    if not uid:
        m = re.search(r"\buid=(\d+)\b", line)
        uid = m.group(1) if m else None
    user = user_name(uid)
    exe = (joined.exe if joined else None) or ""
    command = (joined.command if joined and joined.command else "") or ""
    acct_m = _ACCT.search(line)
    acct = acct_m.group(1) if acct_m else None
    success = "res=success" in line or "res=success" in line.replace("'", "")

    if is_service_account(uid, user) and (_SU_EXE.search(line) or basename(exe) == "su"):
        if success or "USER_AUTH" in line or "USER_START" in line or "CRED_ACQ" in line:
            target = acct or "another account"
            if target not in {user, "www-data", "apache", "nginx"}:
                hits.append(
                    _hit(
                        "privilege_escalation",
                        "audit",
                        f"{user or uid} switched to {target} via su",
                        line,
                        "service-account-su",
                        0.96,
                    )
                )

    hay = command or line
    if _SHADOW.search(hay) or _SHADOW.search(line):
        hits.append(
            _hit(
                "privilege_escalation",
                "audit_command",
                (command or hay)[:180],
                hay,
                "shadow-read",
                0.95,
            )
        )
    elif (_SUDO_EXE.search(line) or basename(exe) == "sudo") and command and command != exe:
        if _SHADOW.search(command) or re.search(r"(?i)\b(?:/etc/shadow|useradd|chmod\s+u\+s)\b", command):
            hits.append(
                _hit(
                    "privilege_escalation",
                    "audit_command",
                    command[:180],
                    command,
                    "sudo-sensitive-command",
                    0.94,
                )
            )
    return hits


def detect_host(line: str, joined: JoinedAudit | None = None) -> list[AttackHit]:
    hits: list[AttackHit] = []
    actor = _service_account_exec(line, joined)
    if actor:
        hits.append(actor)
    hits.extend(_audit_account_switch(line, joined))
    hits.extend(_context_exfil(line, joined))

    haystacks: list[tuple[str, str]] = [("raw", line)]
    if joined and joined.command and joined.command not in line:
        haystacks.append(("audit_command", joined.command))

    for field, text in haystacks:
        for kind, rules in (
            ("reverse_shell", _REVERSE_SHELL),
            ("log_tampering", _LOG_TAMPER),
            ("persistence", _PERSIST),
            ("uid0_account", _UID0),
        ):
            hit = _match_rules(kind, text, field, rules)
            if hit:
                hits.append(hit)
        m = _EDITOR_SHELL.search(text)
        if m:
            hits.append(_hit("privilege_escalation", field, m.group(0), text, _EDITOR_SHELL.pattern))
        m = _CRON_TMP.search(text)
        if m:
            hits.append(_hit("persistence", field, m.group(0), text, _CRON_TMP.pattern))
        m = _DROP_TMP.search(text)
        if m:
            hits.append(_hit("persistence", field, m.group(0), text, _DROP_TMP.pattern))
        m = _STAGE_ARCHIVE.search(text)
        if m:
            hits.append(_hit("exfiltration", field, m.group(0), text, _STAGE_ARCHIVE.pattern))
        m = _AUDIT_STOP.search(text)
        if m:
            hits.append(_hit("defense_evasion", field, m.group(0), text, _AUDIT_STOP.pattern))

    seen: set[tuple[str, str]] = set()
    out: list[AttackHit] = []
    for hit in hits:
        key = (hit.kind, hit.evidence.lower())
        if key in seen:
            continue
        seen.add(key)
        out.append(hit)
    return out
