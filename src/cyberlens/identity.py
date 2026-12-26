from __future__ import annotations

import re
from pathlib import Path

UID_NAMES = {
    "0": "root",
    "33": "www-data",
    "48": "apache",
    "99": "nobody",
    "65534": "nobody",
}

SERVICE_UIDS = {"33", "48", "99", "65534"}
SERVICE_USERS = {"www-data", "apache", "nginx", "httpd", "nobody", "www"}

SHELLS = {
    "sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish",
}
INTERPRETERS = {
    "python", "python2", "python3", "perl", "ruby", "php", "php-cgi",
    "node", "nodejs", "lua", "pwsh", "powershell",
}
RECON = {"uname", "id", "whoami", "hostname", "wget", "curl", "nc", "ncat", "netcat", "socat"}
SERVICE_RISKY = SHELLS | INTERPRETERS | RECON

_UNSET_AUID = {"", "4294967295", "-1", "unset"}


def basename(path: str | None) -> str:
    if not path:
        return ""
    return Path(path).name.lower()


def user_name(uid: str | None, fallback: str | None = None) -> str | None:
    if fallback:
        return fallback
    if uid is None:
        return None
    return UID_NAMES.get(uid, uid)


def is_service_account(uid: str | None = None, user: str | None = None) -> bool:
    if uid and uid in SERVICE_UIDS:
        return True
    if user and user.lower() in SERVICE_USERS:
        return True
    return False


def is_unset_auid(auid: str | None) -> bool:
    return auid is None or auid in _UNSET_AUID


def is_interactive_auid(auid: str | None) -> bool:
    return bool(auid) and auid not in _UNSET_AUID and auid != "0"


_INTERNAL = re.compile(r"^(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[0-1])\.|169\.254\.)")
_HOSTISH = re.compile(r"^[A-Za-z0-9._:-]+$")


def dest_scope(host: str | None) -> str:
    """Return internal, external, or unknown for a transfer destination."""
    if not host:
        return "unknown"
    h = host.strip("[]").lower()
    if h in {"localhost", "localhost.localdomain"} or h.endswith(".local"):
        return "internal"
    if _INTERNAL.match(h):
        return "internal"
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", h):
        return "external"
    if _HOSTISH.match(h) and "." in h:
        # Public DNS name: treat as external unless it looks like an internal zone.
        if h.endswith(".internal") or h.endswith(".lan") or h.endswith(".localdomain"):
            return "internal"
        return "external"
    return "unknown"


def parse_scp_target(command: str) -> tuple[str | None, str | None]:
    """Return (host, path) for user@host:path or host:path destinations."""
    parts = command.split()
    for tok in reversed(parts[1:]):
        if ":" not in tok or tok.startswith("-"):
            continue
        left, right = tok.split(":", 1)
        host = left.split("@")[-1]
        if host:
            return host, right
    return None, None
