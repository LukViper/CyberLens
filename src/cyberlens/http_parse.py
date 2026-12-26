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
