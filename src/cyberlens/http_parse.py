from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote_plus

# Combined / common Apache-style access log.
_ACCESS_RE = re.compile(
    r"^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "
    r'"(?P<method>[A-Z]+) (?P<path>\S+) (?P<proto>[^"]+)" '
    r"(?P<status>\d{3}) (?P<size>\S+)"
    r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)


@dataclass
class HttpRequest:
    client_ip: str
    timestamp: str
    method: str
    path: str
    protocol: str
    status: int
    size: str
    referer: str
    user_agent: str

    @property
    def decoded_path(self) -> str:
        return url_decode(self.path)

    @property
    def decoded_user_agent(self) -> str:
        return url_decode(self.user_agent)

    @property
    def decoded_referer(self) -> str:
        return url_decode(self.referer)


def url_decode(value: str, rounds: int = 3) -> str:
    """Percent-decode and plus-decode, repeating for double-encoded payloads."""
    cur = value or ""
    for _ in range(max(1, rounds)):
        nxt = unquote_plus(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


_ERROR_CLIENT = re.compile(
    r"\[client (?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]+)(?::\d+)?\]"
)
_ERROR_PATH = (
    re.compile(r"script '(?P<path>[^']+)' not found", re.I),
    re.compile(r"client denied by server configuration:\s*(?P<path>\S+)", re.I),
    re.compile(r"matching request:\s*(?P<path>\S+)", re.I),
    re.compile(r"File does not exist:\s*(?P<path>\S+)", re.I),
    re.compile(r"Cannot serve directory (?P<path>\S+)", re.I),
)


@dataclass
class HttpError:
    client_ip: str | None
    path: str | None
    status: int | None
    message: str


def parse_error_log(line: str) -> HttpError | None:
    """Parse an Apache error-log line for client IP, path, and failure status."""
    if "[client " not in line and "script '" not in line and "client denied" not in line:
        if not line.startswith("[") or "] [" not in line:
            return None
    client = _ERROR_CLIENT.search(line)
    path = None
    for pat in _ERROR_PATH:
        m = pat.search(line)
        if m:
            path = m.group("path").rstrip(":,")
            break
    if client is None and path is None:
        return None
    low = line.lower()
    status = None
    if "not found" in low or "does not exist" in low or "unable to stat" in low:
        status = 404
    elif "denied" in low or "forbidden" in low or "cannot serve directory" in low:
        status = 403
    elif "negotiation" in low:
        status = 404
    return HttpError(
        client_ip=client.group("ip") if client else None,
        path=path,
        status=status,
        message=line,
    )


def parse_access_log(line: str) -> HttpRequest | None:
    m = _ACCESS_RE.match(line.strip())
    if not m:
        return None
    return HttpRequest(
        client_ip=m.group("ip"),
        timestamp=m.group("ts"),
        method=m.group("method"),
        path=m.group("path"),
        protocol=m.group("proto"),
        status=int(m.group("status")),
        size=m.group("size"),
        referer=m.group("referer") or "",
        user_agent=m.group("ua") or "",
    )
