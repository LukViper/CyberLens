"""Shared regular forms for IPs, versions, and other regular entities."""

from __future__ import annotations

import re

VERSION_TOKEN = r"\d+\.\d+(?:\.\d+)*[a-zA-Z]?(?:p\d+)?"
VERSION_RE = re.compile(rf"\b(?:v(?:ersion)?\s*)?({VERSION_TOKEN})\b", re.I)
IP_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b"
)
PORT_RE = re.compile(r"\b(?:port|dst port|dpt)\s*[:=]?\s*(\d{1,5})\b", re.I)
USERNAME_PATTERNS = [
    re.compile(r"\binvalid user\s+([A-Za-z0-9._-]+)\b", re.I),
    re.compile(r"\b(?:user|uid|account name)\s*[:=]\s*([A-Za-z0-9._-]+)\b", re.I),
    re.compile(r"\bfor user\s+([A-Za-z0-9._-]+)\b", re.I),
    re.compile(r"\bfor\s+([A-Za-z0-9._-]+)\s+from\b", re.I),
]
USER_STOP = frozenset({"user", "invalid", "uid", "the", "from", "port", "for"})
TIMESTAMP_PATTERNS = [
    re.compile(
        r"\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}(?::\d{2})?\b"
    ),
    re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\b"),
]
FILE_RE = re.compile(
    r"(?:COMMAND=)?("
    r"/(?:bin|usr|etc|opt|home|var|tmp|lib|sbin|root|proc)[\w./-]*"
    r"|[\w.-]+\.(?:exe|so|conf|log|sh|bin|jar)"
    r")\b",
    re.I,
)
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|local|edu|example)\b", re.I
)
PROCESS_RE = re.compile(r"\b([a-z0-9_-]+)\[\d+\]")
OS_RE = re.compile(
    r"\b(Ubuntu|Debian|CentOS|RedHat|Red Hat|FreeBSD|Unix|Linux|Windows|Fedora)\b"
)
PRODUCT_VERSION_RE = re.compile(
    rf"(?P<name>[A-Za-z][A-Za-z0-9.]*)(?:/|[_ ]|-)(?P<ver>{VERSION_TOKEN})"
)
