from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from cyberlens.utility.runner import CommandError, CommandRunner
from cyberlens.utility.schema import FirmwareUpdateHint, PackageInfo

RELEVANT_PACKAGE_PREFIXES = (
    "kernel",
    "linux-image",
    "linux-firmware",
    "mt7xxx-firmware",
    "iwlwifi",
    "nvidia",
    "akmod-nvidia",
    "kmod-nvidia",
    "xorg-x11-drv-nvidia",
    "amd-gpu-firmware",
    "intel-gpu-firmware",
    "mesa-dri-drivers",
    "libgl1-mesa-dri",
)
RPM_PACKAGES = (
    "kernel",
    "kernel-core",
    "linux-firmware",
    "nvidia-gpu-firmware",
    "amd-gpu-firmware",
    "intel-gpu-firmware",
    "mesa-dri-drivers",
    "akmod-nvidia",
    "kmod-nvidia",
    "xorg-x11-drv-nvidia",
    "nvidia-driver",
    "microcode_ctl",
)
_IN_TREE_DRIVERS = {"i915", "xe", "amdgpu", "nouveau"}


def parse_cpuinfo(text: str) -> tuple[str | None, str | None]:
    vendor = model = None
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, value = [part.strip() for part in line.split(":", 1)]
        if key in {"vendor_id", "CPU implementer"} and not vendor:
            vendor = {"GenuineIntel": "Intel", "AuthenticAMD": "AMD"}.get(value, value)
        elif key in {"model name", "Processor"} and not model:
            model = value
        if vendor and model:
            break
    return vendor, model


def linux_cpu(root: Path) -> tuple[str | None, str | None]:
    try:
        text = (root / "proc" / "cpuinfo").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None, None
    return parse_cpuinfo(text)


def driver_in_tree(driver_name: str | None, os_family: str) -> bool:
    if os_family != "linux" or not driver_name:
        return False
    return driver_name.lower() in _IN_TREE_DRIVERS


def _relevant(name: str) -> bool:
    return any(name.startswith(prefix) for prefix in RELEVANT_PACKAGE_PREFIXES)


def collect_linux_packages(runner: CommandRunner, distro_id: str | None, warnings: list[str]) -> list[PackageInfo]:
    packages: list[PackageInfo] = []
    distro = (distro_id or "").lower()
    try:
        if runner.which("rpm") and distro in {"fedora", "rhel", "centos", "rocky", "almalinux", ""}:
            result = runner.run(
                ["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"],
                timeout=20,
            )
            for line in result.stdout.splitlines():
                if "\t" not in line:
                    continue
                name, version = line.split("\t", 1)
                name, version = name.strip(), version.strip()
                if name and version and _relevant(name):
                    packages.append(PackageInfo(name=name, version=version))
        elif runner.which("dpkg-query"):
            result = runner.run(
                ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${db:Status-Abbrev}\n"],
                timeout=20,
            )
            for line in result.stdout.splitlines():
                parts = line.split("\t")
                if len(parts) < 3 or not parts[2].strip().startswith("ii"):
                    continue
                name, version = parts[0].strip(), parts[1].strip()
                if name and version and _relevant(name):
                    packages.append(PackageInfo(name=name, version=version))
    except CommandError as exc:
        warnings.append(str(exc))
    packages.sort(key=lambda p: p.name)
    return packages[:200]


def collect_dkms(runner: CommandRunner, warnings: list[str]) -> list[PackageInfo]:
    if not runner.which("dkms"):
        return []
    try:
        result = runner.run(["dkms", "status"], timeout=12)
    except CommandError as exc:
        warnings.append(str(exc))
        return []
    out: list[PackageInfo] = []
    for line in result.stdout.splitlines():
        if ":" not in line:
            continue
        left = line.rsplit(":", 1)[0]
        parts = [p.strip() for p in left.split(",") if p.strip()]
        if not parts:
            continue
        if "/" in parts[0]:
            module, version = parts[0].split("/", 1)
        elif len(parts) >= 2:
            module, version = parts[0], parts[1]
        else:
            continue
        if module and version:
            out.append(PackageInfo(name=module, version=version))
    return out[:50]


def collect_firmware_updates(runner: CommandRunner, warnings: list[str]) -> list[FirmwareUpdateHint]:
    if not runner.which("fwupdmgr"):
        return []
    try:
        result = runner.run(["fwupdmgr", "get-updates", "--json"], timeout=20)
    except CommandError as exc:
        warnings.append(str(exc))
        return []
    if result.returncode == 2 or not result.stdout.strip():
        return []
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        if result.stderr:
            warnings.append(f"fwupd: {result.stderr.strip()[:200]}")
        return []
    hints: list[FirmwareUpdateHint] = []
    for device in payload.get("Devices") or []:
        name = device.get("Name")
        releases = device.get("Releases") or []
        if not name or not releases:
            continue
        release = releases[0]
        version = release.get("Version")
        if not version:
            continue
        created = release.get("Created")
        release_date = None
        if isinstance(created, int):
            release_date = datetime.fromtimestamp(created, tz=timezone.utc).isoformat()
        hints.append(
            FirmwareUpdateHint(
                device_name=str(name),
                vendor=release.get("Vendor") or device.get("Vendor"),
                current_version=device.get("Version"),
                available_version=str(version),
                summary=release.get("Summary"),
                release_date=release_date,
                details_url=release.get("Homepage") or release.get("DetailsUrl"),
                source="lvfs (via local fwupd)",
            )
        )
    return hints[:50]


def windows_cpu(payload: dict) -> tuple[str | None, str | None]:
    vendor = payload.get("cpu_vendor")
    model = payload.get("cpu_model")
    if isinstance(vendor, str):
        vendor = re.sub(r"GenuineIntel", "Intel", vendor)
        vendor = re.sub(r"AuthenticAMD", "AMD", vendor)
    return (vendor or None), (model or None)
