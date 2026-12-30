#!/usr/bin/env python3
"""Extract Wardbeck v2.0 intranet logs from Zenodo with HTTP range requests."""

from __future__ import annotations

import struct
import zlib
from pathlib import Path
from urllib.request import Request, urlopen

URL = "https://zenodo.org/api/records/5789064/files/wardbeck.zip/content"
SIZE = 17163231368
OUT = Path(__file__).resolve().parent / "data"
WANTED_PREFIXES = (
    "gather/intranet_server/logs/apache2/",
    "gather/intranet_server/logs/audit/",
    "labels/intranet_server/logs/apache2/",
    "labels/intranet_server/logs/audit/",
)


def fetch(start: int, end: int) -> bytes:
    req = Request(URL, headers={"Range": f"bytes={start}-{end}", "User-Agent": "CyberLens-eval"})
    with urlopen(req, timeout=120) as resp:
        data = resp.read()
    expected = end - start + 1
    if len(data) != expected:
        raise RuntimeError(f"range {start}-{end} returned {len(data)} bytes, expected {expected}")
    return data


def zip64_extra(extra: bytes, compressed: int, uncompressed: int, offset: int) -> tuple[int, int, int]:
    pos = 0
    while pos + 4 <= len(extra):
        header_id, size = struct.unpack_from("<HH", extra, pos)
        pos += 4
        block = extra[pos : pos + size]
        pos += size
        if header_id != 1:
            continue
        cursor = 0
        if uncompressed == 0xFFFFFFFF:
            uncompressed = struct.unpack_from("<Q", block, cursor)[0]
            cursor += 8
        if compressed == 0xFFFFFFFF:
            compressed = struct.unpack_from("<Q", block, cursor)[0]
            cursor += 8
        if offset == 0xFFFFFFFF:
            offset = struct.unpack_from("<Q", block, cursor)[0]
        break
    return compressed, uncompressed, offset


def central_directory() -> list[dict]:
    tail = fetch(SIZE - 65536, SIZE - 1)
    loc = tail.rfind(b"PK\x06\x07")
    if loc < 0:
        raise RuntimeError("ZIP64 locator not found")
    zip64_offset = struct.unpack_from("<Q", tail, loc + 8)[0]
    record = fetch(zip64_offset, zip64_offset + 55)
    if record[:4] != b"PK\x06\x06":
        raise RuntimeError("ZIP64 EOCD missing")
    cd_size = struct.unpack_from("<Q", record, 40)[0]
    cd_offset = struct.unpack_from("<Q", record, 48)[0]
    blob = fetch(cd_offset, cd_offset + cd_size - 1)
    entries = []
    pos = 0
    while pos + 46 <= len(blob) and blob[pos : pos + 4] == b"PK\x01\x02":
        method = struct.unpack_from("<H", blob, pos + 10)[0]
        compressed, uncompressed = struct.unpack_from("<II", blob, pos + 20)
        name_len, extra_len, comment_len = struct.unpack_from("<HHH", blob, pos + 28)
        offset = struct.unpack_from("<I", blob, pos + 42)[0]
        name = blob[pos + 46 : pos + 46 + name_len].decode("utf-8")
        extra = blob[pos + 46 + name_len : pos + 46 + name_len + extra_len]
        compressed, uncompressed, offset = zip64_extra(extra, compressed, uncompressed, offset)
        entries.append(
            {
                "name": name,
                "method": method,
                "compressed": compressed,
                "uncompressed": uncompressed,
                "offset": offset,
            }
        )
        pos += 46 + name_len + extra_len + comment_len
    return entries


def wanted(name: str) -> bool:
    normalized = name[2:] if name.startswith("./") else name
    if normalized.endswith("/"):
        return False
    return any(normalized.startswith(prefix) or f"/{prefix}" in f"/{normalized}" for prefix in WANTED_PREFIXES)


def extract_member(entry: dict) -> None:
    header = fetch(entry["offset"], entry["offset"] + 29)
    if header[:4] != b"PK\x03\x04":
        raise RuntimeError(f"local header missing for {entry['name']}")
    name_len, extra_len = struct.unpack_from("<HH", header, 26)
    data_start = entry["offset"] + 30 + name_len + extra_len
    payload = fetch(data_start, data_start + entry["compressed"] - 1) if entry["compressed"] else b""
    if entry["method"] == 0:
        raw = payload
    elif entry["method"] == 8:
        raw = zlib.decompress(payload, -15)
    else:
        raise RuntimeError(f"unsupported compression {entry['method']} for {entry['name']}")
    if len(raw) != entry["uncompressed"]:
        raise RuntimeError(f"size mismatch for {entry['name']}")
    rel = entry["name"]
    if rel.startswith("./"):
        rel = rel[2:]
    # Keep gather/ and labels/ at the dataset root even if the zip has a prefix.
    for marker in ("gather/", "labels/"):
        idx = rel.find(marker)
        if idx >= 0:
            rel = rel[idx:]
            break
    dest = OUT / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(raw)
    print(f"extracted {rel} ({len(raw)} bytes)", flush=True)


def main() -> None:
    entries = [item for item in central_directory() if wanted(item["name"])]
    if not entries:
        raise SystemExit("no matching intranet files in wardbeck.zip")
    print(f"matched {len(entries)} files", flush=True)
    for entry in sorted(entries, key=lambda item: item["name"]):
        extract_member(entry)


if __name__ == "__main__":
    main()
