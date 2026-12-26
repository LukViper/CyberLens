from __future__ import annotations

import re
from dataclasses import dataclass


TOKEN_RE = re.compile(r"\S+")


@dataclass
class Token:
    text: str
    start: int
    end: int


def tokenize(text: str) -> list[Token]:
    return [Token(m.group(), m.start(), m.end()) for m in TOKEN_RE.finditer(text)]


def normalize_ws(text: str) -> str:
    """Light cleaning that does not destroy original evidence (caller keeps raw)."""
    return text.replace("\t", " ").rstrip("\n")


def split_lines(text: str) -> list[str]:
    lines = [normalize_ws(line) for line in text.splitlines()]
    return [line for line in lines if line.strip()]
