"""Detect the filesystem, swap, and distro family that repair advice depends on."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

_FAMILIES = {
    "fedora": {"fedora", "rhel", "centos", "rocky", "almalinux", "nobara", "amzn"},
    "debian": {"debian", "ubuntu", "linuxmint", "pop", "kali", "raspbian", "elementary", "zorin"},
    "arch": {"arch", "manjaro", "endeavouros", "cachyos", "garuda"},
    "suse": {"suse", "opensuse", "opensuse-leap", "opensuse-tumbleweed", "sles"},
}
_ATOMIC_VARIANTS = {"silverblue", "kinoite", "sericea", "onyx", "iot", "coreos", "bazzite", "bluefin", "aurora", "sway-atomic", "budgie-atomic", "cosmic-atomic"}
_REAL_FS = {"ext2", "ext3", "ext4", "btrfs", "xfs", "f2fs", "zfs", "bcachefs", "ntfs", "ntfs3", "vfat", "exfat", "overlay", "jfs", "reiserfs"}


def distro_family(distro_id: str | None, distro_like: list[str] | None = None) -> str | None:
    for name in [distro_id or "", *(distro_like or [])]:
        name = name.lower()
        if name == "windows":
            return "windows"
        for family, members in _FAMILIES.items():
            if name in members:
                return family
    return None


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _unescape(path: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), path)


def parse_mounts(text: str) -> list[dict[str, str]]:
    mounts: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[2] not in _REAL_FS:
            continue
        device, mount, fstype, opts = _unescape(parts[0]), _unescape(parts[1]), parts[2], parts[3]
        if fstype == "overlay" and mount != "/":
            continue
        subvol = next((o for o in opts.split(",") if o.startswith("subvol=")), "")
        key = (device, subvol)
        if key in seen or mount in {m["mount"] for m in mounts}:
            continue
        seen.add(key)
        mounts.append({"mount": mount, "device": device, "fstype": fstype})
    return mounts[:12]


def parse_swaps(text: str) -> list[dict[str, Any]]:
    swaps = []
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 3 or not parts[2].isdigit():
            continue
        name = _unescape(parts[0])
        kind = "zram" if "/zram" in name else ("file" if parts[1] == "file" else "partition")
        swaps.append({"name": name, "type": kind, "size_mib": int(parts[2]) // 1024})
    return swaps


def collect_system_profile(
    root: Path,
    distro_id: str | None,
    distro_like: list[str],
    variant: str | None = None,
) -> dict[str, Any]:
    profile: dict[str, Any] = {}
    family = distro_family(distro_id, distro_like)
    if family:
        profile["distro_family"] = family
    if (variant or "").lower() in _ATOMIC_VARIANTS or (root / "run/ostree-booted").exists():
        profile["immutable"] = True

    mounts = parse_mounts(_read(root / "proc/mounts") or "")
    if mounts:
        profile["filesystems"] = mounts
        rootfs = next((m for m in mounts if m["mount"] == "/"), None)
        if rootfs:
            profile["root_filesystem"] = rootfs["fstype"]

    swaps_text = _read(root / "proc/swaps")
    if swaps_text is not None:
        swaps = parse_swaps(swaps_text)
        profile["swap"] = swaps
        profile["swap_type"] = "+".join(sorted({s["type"] for s in swaps})) or "none"
        if (_read(root / "sys/module/zswap/parameters/enabled") or "").strip() in {"Y", "1"}:
            profile["zswap"] = True
        if any(s["type"] == "zram" for s in swaps):
            for rel in ("etc/systemd/zram-generator.conf", "usr/lib/systemd/zram-generator.conf"):
                if (root / rel).exists():
                    profile["zram_config"] = "/" + rel
                    break

    meminfo = _read(root / "proc/meminfo") or ""
    m = re.search(r"^MemTotal:\s+(\d+)", meminfo, re.M)
    if m:
        profile["ram_mib"] = int(m.group(1)) // 1024
    return profile


def windows_profile(payload: dict[str, Any]) -> dict[str, Any]:
    def rows(value: Any) -> list[dict[str, Any]]:
        if isinstance(value, dict):
            return [value]
        return [v for v in value or [] if isinstance(v, dict)]

    profile: dict[str, Any] = {"distro_family": "windows"}
    mounts = [
        {"mount": str(v.get("DeviceID")), "device": str(v.get("DeviceID")), "fstype": str(v.get("FileSystem")).lower()}
        for v in rows(payload.get("volumes"))
        if v.get("FileSystem")
    ]
    if mounts:
        profile["filesystems"] = mounts
        system = str(payload.get("system_drive") or "C:")
        profile["root_filesystem"] = next((m["fstype"] for m in mounts if m["mount"] == system), mounts[0]["fstype"])
    if "pagefiles" in payload:
        profile["swap"] = [
            {"name": str(p.get("Name")), "type": "pagefile", "size_mib": int(p.get("AllocatedBaseSize") or 0)}
            for p in rows(payload.get("pagefiles"))
        ]
        profile["swap_type"] = "pagefile" if profile["swap"] else "none"
    if payload.get("ram_kib"):
        profile["ram_mib"] = int(payload["ram_kib"]) // 1024
    return profile


def describe_profile(profile: dict[str, Any]) -> list[str]:
    lines = []
    if profile.get("ram_mib"):
        lines.append(f"RAM {profile['ram_mib'] / 1024:.1f} GiB")
    if profile.get("root_filesystem"):
        lines.append(f"Filesystem {profile['root_filesystem']}")
    kind = profile.get("swap_type")
    if kind == "none":
        lines.append("Swap none")
    elif kind:
        size = sum(s.get("size_mib") or 0 for s in profile.get("swap") or [])
        lines.append(f"Swap {kind} {size / 1024:.1f} GiB")
    return lines
