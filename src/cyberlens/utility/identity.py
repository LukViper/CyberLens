from __future__ import annotations

import json
import platform
import re
from pathlib import Path

from cyberlens.utility.inventory import (
    collect_dkms,
    collect_firmware_updates,
    collect_linux_packages,
    driver_in_tree,
    linux_cpu,
    windows_cpu,
)
from cyberlens.utility.runner import CommandError, CommandRunner, LiveRunner
from cyberlens.utility.schema import ComponentInfo, DeviceIdentity
from cyberlens.utility.system_profile import collect_system_profile, windows_profile

_LSPCI_VGA = re.compile(
    r"^[0-9a-f:.]+?\s+(?:VGA compatible controller|3D controller|Display controller)\s+"
    r"\[.*?\]:\s+(?P<name>.+?)\s+\[(?P<vendor>[0-9a-f]{4}):(?P<device>[0-9a-f]{4})\]",
    re.I,
)
_NVIDIA_VER = re.compile(r"\b(\d+\.\d+(?:\.\d+)?)\b")


def _read_text(path: Path) -> str | None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None
    return text or None


def _parse_os_release(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in text.splitlines():
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        out[key.strip()] = value.strip().strip('"')
    return out


def detect_platform(explicit: str | None = None) -> str:
    if explicit:
        name = explicit.strip().lower()
        if name in {"linux", "windows"}:
            return name
    system = platform.system().lower()
    if system.startswith("win"):
        return "windows"
    if system == "linux":
        return "linux"
    return system or "other"


def collect_identity(
    *,
    sys_root: Path | None = None,
    runner: CommandRunner | None = None,
    platform_name: str | None = None,
    warnings: list[str] | None = None,
) -> DeviceIdentity:
    plat = detect_platform(platform_name)
    notes = warnings if warnings is not None else []
    run = runner or LiveRunner()
    root = sys_root or Path("/")
    if plat == "windows":
        return _windows_identity(run, notes)
    return _linux_identity(root, run, notes)


def _linux_identity(root: Path, runner: CommandRunner, warnings: list[str]) -> DeviceIdentity:
    os_rel = _parse_os_release(_read_text(root / "etc" / "os-release") or "")
    dmi = root / "sys" / "class" / "dmi" / "id"
    kernel = _read_text(root / "proc" / "sys" / "kernel" / "osrelease")
    if not kernel:
        try:
            result = runner.run(["uname", "-r"], timeout=5)
            if result.ok:
                kernel = result.stdout.strip() or None
        except CommandError as exc:
            warnings.append(str(exc))
    arch = platform.machine() or None
    distro_like = [part for part in (os_rel.get("ID_LIKE") or "").split() if part]
    cpu_vendor, cpu_model = linux_cpu(root)
    identity = DeviceIdentity(
        platform="linux",
        os_family="linux",
        os_name=os_rel.get("NAME"),
        os_version=os_rel.get("VERSION_ID"),
        os_pretty=os_rel.get("PRETTY_NAME"),
        distro_id=os_rel.get("ID"),
        distro_like=distro_like,
        version_codename=os_rel.get("VERSION_CODENAME"),
        kernel_or_build=kernel,
        architecture=arch,
        manufacturer=_read_text(dmi / "sys_vendor"),
        model=_read_text(dmi / "product_name"),
        family=_read_text(dmi / "product_family"),
        bios_version=_read_text(dmi / "bios_version"),
        bios_date=_read_text(dmi / "bios_date"),
        cpu_vendor=cpu_vendor,
        cpu_model=cpu_model,
    )
    identity.components.extend(_linux_gpus(root, runner, warnings, kernel))
    nvidia_mod = _linux_nvidia_module_version(root)
    nvidia_user = _linux_nvidia_userspace_version(runner)
    nvidia_ver = nvidia_mod or nvidia_user
    if nvidia_ver:
        gpu = next((c for c in identity.components if (c.vendor_id or "") == "10de" or (c.vendor_name or "").lower().startswith("nvidia")), None)
        if gpu is None:
            identity.components.append(
                ComponentInfo(
                    category="gpu",
                    vendor_name="NVIDIA",
                    product_name="NVIDIA GPU",
                    vendor_id="10de",
                    driver_name="nvidia",
                    driver_version=nvidia_ver,
                    userspace_version=nvidia_user,
                    driver_provider="NVIDIA",
                    driver_in_tree=False,
                    bus="pci",
                )
            )
        else:
            gpu.driver_name = "nvidia"
            gpu.driver_version = nvidia_ver
            gpu.userspace_version = nvidia_user
            gpu.driver_provider = "NVIDIA"
            gpu.driver_in_tree = False
    identity.packages = collect_linux_packages(runner, identity.distro_id, warnings)
    identity.dkms = collect_dkms(runner, warnings)
    identity.firmware_updates = collect_firmware_updates(runner, warnings)
    identity.system = collect_system_profile(root, identity.distro_id, distro_like, os_rel.get("VARIANT_ID"))
    return identity


def _linux_nvidia_module_version(root: Path) -> str | None:
    proc = _read_text(root / "proc" / "driver" / "nvidia" / "version")
    if proc:
        m = _NVIDIA_VER.search(proc)
        if m:
            return m.group(1)
    return None


def _linux_nvidia_userspace_version(runner: CommandRunner) -> str | None:
    if not runner.which("nvidia-smi"):
        return None
    try:
        result = runner.run(["nvidia-smi", "--query-gpu=driver_version", "--format=csv,noheader"], timeout=8)
        if result.ok and result.stdout.strip():
            return result.stdout.strip().splitlines()[0].strip()
    except CommandError:
        return None
    return None


def _linux_gpus(
    root: Path,
    runner: CommandRunner,
    warnings: list[str],
    kernel: str | None,
) -> list[ComponentInfo]:
    text = ""
    if runner.which("lspci"):
        try:
            result = runner.run(["lspci", "-nn"], timeout=8)
            if result.ok:
                text = result.stdout
            elif result.stderr:
                warnings.append(f"lspci: {result.stderr.strip()}")
        except CommandError as exc:
            warnings.append(str(exc))
    if not text:
        fixture = root / "lspci.txt"
        text = _read_text(fixture) or ""
    gpus: list[ComponentInfo] = []
    for line in text.splitlines():
        m = _LSPCI_VGA.search(line)
        if not m:
            continue
        name = m.group("name").strip()
        vendor_id = m.group("vendor").lower()
        device_id = m.group("device").lower()
        vendor_name = name.split()[0] if name else None
        driver_name = None
        if vendor_id == "10de":
            vendor_name = "NVIDIA"
            driver_name = "nvidia"
        elif vendor_id == "8086":
            vendor_name = "Intel"
            driver_name = "i915"
        elif vendor_id in {"1002", "1022"}:
            vendor_name = "AMD"
            driver_name = "amdgpu"
        in_tree = driver_in_tree(driver_name, "linux")
        gpus.append(
            ComponentInfo(
                category="gpu",
                vendor_name=vendor_name,
                product_name=name,
                vendor_id=vendor_id,
                device_id=device_id,
                driver_name=driver_name,
                driver_version=kernel if in_tree else None,
                driver_provider="Linux kernel" if in_tree else vendor_name,
                driver_in_tree=in_tree,
                bus="pci",
            )
        )
    return gpus


_WIN_PS = (
    "$ErrorActionPreference='Stop'; "
    "$cs=Get-CimInstance Win32_ComputerSystem; "
    "$bios=Get-CimInstance Win32_BIOS; "
    "$os=Get-CimInstance Win32_OperatingSystem; "
    "$cv=Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion'; "
    "$gpus=@(Get-CimInstance Win32_VideoController | Select-Object Name,PNPDeviceID,DriverVersion,DriverDate,AdapterCompatibility); "
    "$cpu=Get-CimInstance Win32_Processor | Select-Object -First 1 Manufacturer,Name; "
    "$vols=@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction SilentlyContinue | Select-Object DeviceID,FileSystem); "
    "$pf=@(Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue | Select-Object Name,AllocatedBaseSize); "
    "[pscustomobject]@{ volumes=$vols; pagefiles=$pf; system_drive=$os.SystemDrive; ram_kib=$os.TotalVisibleMemorySize; "
    "manufacturer=$cs.Manufacturer; model=$cs.Model; family=$cs.SystemFamily; "
    "os=$os.Caption; version=$os.Version; build=$os.BuildNumber; "
    "display_version=$cv.DisplayVersion; arch=$os.OSArchitecture; "
    "bios=$bios.SMBIOSBIOSVersion; bios_date=$bios.ReleaseDate; "
    "cpu_vendor=$cpu.Manufacturer; cpu_model=$cpu.Name; gpus=$gpus "
    "} | ConvertTo-Json -Compress -Depth 4"
)


def _windows_identity(runner: CommandRunner, warnings: list[str]) -> DeviceIdentity:
    shell = "powershell" if runner.which("powershell") else ("pwsh" if runner.which("pwsh") else None)
    payload: dict = {}
    if not shell:
        warnings.append("PowerShell is not available; Windows identity is incomplete.")
    else:
        try:
            result = runner.run(
                [shell, "-NoProfile", "-NonInteractive", "-Command", _WIN_PS],
                timeout=20,
            )
            if result.ok and result.stdout.strip():
                payload = json.loads(result.stdout)
            else:
                warnings.append(f"Windows identity query failed: {(result.stderr or result.stdout).strip()[:200]}")
        except (CommandError, json.JSONDecodeError) as exc:
            warnings.append(f"Windows identity query failed: {exc}")
    identity = DeviceIdentity(
        platform="windows",
        os_family="windows",
        os_name=payload.get("os"),
        os_version=payload.get("display_version") or payload.get("version"),
        os_pretty=payload.get("os"),
        distro_id="windows",
        kernel_or_build=str(payload.get("build") or payload.get("version") or "") or None,
        architecture=payload.get("arch"),
        manufacturer=payload.get("manufacturer"),
        model=payload.get("model"),
        family=payload.get("family"),
        bios_version=payload.get("bios"),
        bios_date=str(payload.get("bios_date") or "") or None,
        cpu_vendor=windows_cpu(payload)[0],
        cpu_model=windows_cpu(payload)[1],
        system=windows_profile(payload),
    )
    gpus = payload.get("gpus") or []
    if isinstance(gpus, dict):
        gpus = [gpus]
    for gpu in gpus:
        if not isinstance(gpu, dict):
            continue
        pnp = str(gpu.get("PNPDeviceID") or "")
        vendor_id = device_id = None
        m = re.search(r"VEN_([0-9A-Fa-f]{4}).*DEV_([0-9A-Fa-f]{4})", pnp)
        if m:
            vendor_id, device_id = m.group(1).lower(), m.group(2).lower()
        identity.components.append(
            ComponentInfo(
                category="gpu",
                vendor_name=gpu.get("AdapterCompatibility"),
                product_name=gpu.get("Name"),
                vendor_id=vendor_id,
                device_id=device_id,
                driver_name=gpu.get("Name"),
                driver_version=gpu.get("DriverVersion"),
                driver_provider=gpu.get("AdapterCompatibility"),
                driver_date=str(gpu.get("DriverDate") or "") or None,
                driver_in_tree=False,
                bus="pci",
            )
        )
    return identity
