"""Build troubleshooting steps that fit this system's distro, filesystem, and swap."""

from __future__ import annotations

import re
import shlex
from typing import Any

from cyberlens.utility.detect import RawIncident
from cyberlens.utility.oom import epoch
from cyberlens.utility.schema import DeviceIdentity, Solution
from cyberlens.utility.system_profile import distro_family

CHANGE_WARNING = "This changes your system. Save your work and make sure you can undo it."
DRIVER_WARNING = "This changes drivers or the kernel. Keep the previous version available in case the system fails to start."
FIRMWARE_WARNING = "A firmware update can leave the device unusable if interrupted. Stay on mains power and confirm the exact model."
DISK_WARNING = "Repairing a damaged filesystem can lose data. Back up first."
SWAP_WARNING = "This changes swap configuration. A mistake in /etc/fstab or swap settings can affect booting."


def check(text: str, command: str | None = None) -> Solution:
    return Solution(text=text, source="local", kind="check", command=command)


def change(text: str, command: str | None = None, warning: str = CHANGE_WARNING) -> Solution:
    return Solution(text=text, source="local", kind="change", command=command, warning=warning)


def _arg(value: Any) -> str | None:
    """Quote a value taken from logs for use in a suggested command."""
    text = str(value or "")
    if not text or text.startswith("-") or not re.fullmatch(r"[\w@:.+/\\-]+", text):
        return None
    return shlex.quote(text)


class _Ctx:
    def __init__(self, raw: RawIncident, device: DeviceIdentity):
        self.raw = raw
        self.f = raw.facts
        self.device = device
        self.sys = device.system or {}
        self.windows = device.os_family == "windows" or device.platform == "windows"
        self.family = self.sys.get("distro_family") or ("windows" if self.windows else distro_family(device.distro_id, device.distro_like))
        self.immutable = bool(self.sys.get("immutable"))
        self.nvidia = "nvidia" in raw.culprit.lower() or raw.kind in {"nvidia_driver", "driver_mismatch"}
        self.packages = {p.name for p in device.packages}
        boot = self.f.get("boot_id") or next((o[0] for o in raw.occurrences if o[0]), None)
        self.boot = f"-b {boot}" if boot and re.fullmatch(r"[0-9a-f]{32}", str(boot)) else "-b"

    def kernel_log(self, pattern: str | None = None) -> str:
        cmd = f"journalctl -k {self.boot}" if self.boot != "-b" else "journalctl _TRANSPORT=kernel"
        return f"{cmd} -g '{pattern}'" if pattern else cmd

    def updates_check(self) -> Solution | None:
        cmd = "rpm-ostree upgrade --check" if self.immutable and self.family == "fedora" else {
            "fedora": "dnf check-update",
            "debian": "apt list --upgradable",
            "arch": "checkupdates",
            "suse": "zypper list-updates",
        }.get(self.family or "")
        return check("See which updates are available.", cmd) if cmd else None

    def update(self, what: str) -> Solution:
        cmd = "rpm-ostree upgrade" if self.immutable and self.family == "fedora" else {
            "fedora": "sudo dnf upgrade --refresh",
            "debian": "sudo apt update && sudo apt upgrade",
            "arch": "sudo pacman -Syu",
            "suse": "sudo zypper update",
        }.get(self.family or "")
        if self.windows:
            return change(f"Update {what} through Windows Update or the vendor's installer.", warning=DRIVER_WARNING)
        if cmd:
            return change(f"Update {what} with your distribution's packages.", cmd, DRIVER_WARNING)
        return change(f"Update {what} with your distribution's package manager. CyberLens did not recognize this distribution.", warning=DRIVER_WARNING)

    def nvidia_rebuild(self) -> Solution | None:
        if self.windows or self.immutable:
            return None
        if self.family == "fedora" and "akmod-nvidia" in self.packages:
            return change("Rebuild the NVIDIA kernel module for the installed kernels.", "sudo akmods --force && sudo dracut --force", DRIVER_WARNING)
        if any("nvidia" in p.name.lower() for p in self.device.dkms):
            return change("Rebuild the NVIDIA DKMS module for the running kernel.", "sudo dkms autoinstall", DRIVER_WARNING)
        return None


def _nvidia(c: _Ctx) -> list[Solution | None]:
    steps: list[Solution | None] = []
    if c.windows:
        steps.append(check("Check the installed driver version.", "nvidia-smi"))
    else:
        steps += [
            check("Read the NVIDIA messages from that boot.", c.kernel_log("NVRM")),
            check("Compare the loaded module with the userspace driver.", "cat /proc/driver/nvidia/version; nvidia-smi"),
            c.updates_check(),
        ]
    if c.f.get("platform_request_failure") and not c.windows:
        steps.append(check("Check whether a firmware update exists for the failed SBIOS/ACPI platform requests.", "fwupdmgr get-updates"))
    steps.append(c.update("the NVIDIA driver"))
    steps.append(c.nvidia_rebuild())
    if c.f.get("platform_request_failure"):
        steps.append(change("If the vendor lists a BIOS fix for SBIOS/ACPI power handling on this exact model, install it.", warning=FIRMWARE_WARNING))
    return steps


def _kernel(c: _Ctx) -> list[Solution | None]:
    steps: list[Solution | None] = [check("Read the full kernel trace from that boot.", c.kernel_log())]
    module = _arg(c.f.get("module_in_trace"))
    if module:
        steps.append(check(f"Show details of the {module} module.", f"modinfo {module}"))
    if c.raw.kind == "kernel_alloc_fail":
        steps.append(check("Check free memory and fragmentation.", "free -h; cat /proc/buddyinfo"))
        steps.append(change("Close memory-heavy applications and retry the workload.", warning="Closing applications can lose unsaved work."))
    steps.append(c.updates_check())
    steps.append(c.update("the NVIDIA driver and kernel" if c.nvidia else "the kernel"))
    if c.nvidia:
        steps.append(c.nvidia_rebuild())
    steps.append(change("If this began after a kernel update, boot the previous kernel from the boot menu.", warning=DRIVER_WARNING))
    return steps


def _swapfile(c: _Ctx) -> Solution | None:
    fs = c.sys.get("root_filesystem")
    if c.immutable:
        return change("Add disk-backed swap by following your distribution's instructions for immutable systems.", warning=SWAP_WARNING)
    if fs == "btrfs":
        return change(
            "Add an 8 GiB swap file in its own btrfs subvolume. Check that 8 GiB is free first, and add the file to /etc/fstab to keep it after reboot.",
            "sudo btrfs subvolume create /swap && sudo btrfs filesystem mkswapfile --size 8g /swap/swapfile && sudo swapon /swap/swapfile",
            SWAP_WARNING + " A btrfs subvolume that holds an active swap file cannot be snapshotted.",
        )
    if fs in {"ext4", "xfs"}:
        return change(
            f"Add an 8 GiB swap file on the {fs} root filesystem. Check that 8 GiB is free and that /swapfile does not exist, then add it to /etc/fstab.",
            "sudo dd if=/dev/zero of=/swapfile bs=1M count=8192 status=progress && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile",
            SWAP_WARNING,
        )
    if fs:
        return change(f"Add a swap partition. CyberLens has no swap file recipe for {fs}.", warning=SWAP_WARNING)
    return check("Find out the root filesystem before adding swap. CyberLens could not detect it.", "findmnt -no FSTYPE /")


def _oom(c: _Ctx) -> list[Solution | None]:
    f = c.f
    steps: list[Solution | None] = []
    at = epoch(f.get("time"))
    if at and f.get("boot_id"):
        steps.append(check("Read the log around the kill.", f"journalctl {c.boot} --since @{int(at) - 60} --until @{int(at) + 30}"))
    elif f.get("killer") != "systemd-oomd":
        steps.append(check("Read the full OOM report.", c.kernel_log("oom|Killed process|swap")))
    steps.append(check("Check current memory and swap use.", "free -h; swapon --show; cat /proc/pressure/memory"))
    steps.append(check("List the largest processes with their full command lines.", "ps -eo pid,rss,args --sort=-rss | head -15"))
    users = f.get("top_memory_users") or []
    for u in users[:3]:
        if u.get("unidentified"):
            steps.append(check(
                f"When {u['name']} runs again, record what it is. The kill log does not include its command line.",
                f"ps -C {shlex.quote(u['name'])} -o pid,rss,args",
            ))
            break
    if f.get("killer") == "systemd-oomd":
        steps.append(check("Show systemd-oomd's monitored groups and limits.", "oomctl"))
    if users:
        top = users[0]["name"]
        steps.append(change(f"Reduce the memory used by {top}, the largest user at kill time: close unused work or set a memory limit in that application.",
                            warning="Closing applications can lose unsaved work, and a limit that is too low can make the application fail."))
    if f.get("constraint") == "cgroup":
        group = f.get("limited_cgroup") or ""
        unit = _arg(group.rstrip("/").rsplit("/", 1)[-1])
        scope = "--user " if "/user@" in group else ""
        if unit:
            steps.append(check(f"Show the memory limit on {unit}.", f"systemctl {scope}show {unit} -p MemoryMax -p MemoryHigh -p MemoryCurrent"))
        steps.append(change(f"Raise the memory limit on {group or 'the limited cgroup'} if the workload needs it. Adding system swap will not lift this limit."))
        return steps
    kind = c.sys.get("swap_type")
    if kind is None:
        steps.append(check("Find out the swap type before changing swap. CyberLens could not detect it.", "swapon --show"))
        return steps
    if "zram" in kind:
        conf = c.sys.get("zram_config")
        steps.append(check("Check how well zram is compressing.", "zramctl" + (f"; cat {conf}" if conf else "")))
        if kind == "zram":
            steps.append(Solution(text="This system swaps only to zram, which keeps compressed data inside RAM. Enlarging zram gives limited relief.", source="local", kind="info"))
    if kind == "file":
        steps.append(change("Enlarge the existing swap file, or add a second one.", warning=SWAP_WARNING))
        return steps
    steps.append(_swapfile(c))
    return steps


def _app(c: _Ctx) -> list[Solution | None]:
    if c.windows:
        return [
            check("Open Reliability Monitor and read the faulting module for this event.", "perfmon /rel"),
            change(f"Update or reinstall {c.f.get('executable') or 'the application'}."),
        ]
    ref = next((o[2] for o in reversed(c.raw.occurrences) if o[2] and "coredump" in o[3]), None)
    steps: list[Solution | None] = []
    if ref:
        steps.append(check("Read the stack trace of the latest crash.", f"coredumpctl info {ref}"))
    else:
        steps.append(check("Read the kernel messages from that boot.", c.kernel_log("segfault|traps")))
    steps.append(c.updates_check())
    steps.append(change(f"Update or reinstall {c.raw.culprit}."))
    return steps


def _disk(c: _Ctx) -> list[Solution | None]:
    if c.windows:
        return [check("Check disk health.", "Get-PhysicalDisk | Get-StorageReliabilityCounter"),
                change("Copy important files to another disk now.", warning="Copying from a failing disk adds load. Copy the most important files first.")]
    dev = str(c.f.get("device") or "")
    disk = re.sub(r"(nvme\d+n\d+)p\d+$", r"\1", dev)
    disk = re.sub(r"^((?:sd|vd|hd)[a-z]+)\d+$", r"\1", disk)
    steps: list[Solution | None] = [check("Read the storage errors from that boot.", c.kernel_log("I/O error|timeout|nvme|ata"))]
    steps.append(check("Check the disk's health report.", f"sudo smartctl -a /dev/{disk}" if _arg(disk) else "lsblk -o NAME,MODEL,SERIAL,SIZE"))
    steps.append(change("Copy important files to another disk now.", warning="Copying from a failing disk adds load. Copy the most important files first."))
    return steps


def _filesystem(c: _Ctx) -> list[Solution | None]:
    dev = c.f.get("device")
    mounts = c.sys.get("filesystems") or []
    mount = next((m for m in mounts if dev and m.get("device", "").endswith("/" + dev)), None)
    fs = c.f.get("filesystem") or (mount or {}).get("fstype") or c.sys.get("root_filesystem")
    if not mount and fs:
        mount = next((m for m in mounts if m.get("fstype") == fs), None)
    path = _arg((mount or {}).get("mount"))
    node = _arg(f"/dev/{dev}" if dev else (mount or {}).get("device"))
    backup = change("Copy readable files to another disk before any repair.", warning="Copying from a failing disk adds load. Copy the most important files first.")
    if c.windows or fs == "ntfs":
        drive = path if c.windows and path else "C:"
        if c.windows:
            return [check("Scan the volume without repairing it.", f"chkdsk {drive} /scan"), backup,
                    change("Repair the volume.", f"chkdsk {drive} /f", DISK_WARNING)]
    steps: list[Solution | None] = [check("List mounted filesystems and free space.", "findmnt -D; df -h")]
    if fs == "btrfs":
        if path:
            steps.append(check("Show btrfs error counters.", f"sudo btrfs device stats {path}"))
        steps += [backup, change("Run a btrfs scrub. Do not run fsck or btrfs check --repair on it.", f"sudo btrfs scrub start {path or '<mount point>'}", DISK_WARNING)]
    elif fs in {"ext2", "ext3", "ext4"}:
        if node:
            steps.append(check(f"Check the {fs} filesystem without writing.", f"sudo e2fsck -n {node}"))
        steps += [backup, change(f"Repair the {fs} filesystem while it is unmounted, for example from a live USB.", f"sudo e2fsck -f {node}" if node else None, DISK_WARNING)]
    elif fs == "xfs":
        steps += [backup, change("Repair the XFS filesystem while it is unmounted.", f"sudo xfs_repair {node}" if node else None, DISK_WARNING)]
    else:
        steps += [backup, change(f"Use the repair tool made for {fs or 'this filesystem'}. Identify the filesystem type first.", warning=DISK_WARNING)]
    return steps


def _service(c: _Ctx) -> list[Solution | None]:
    if c.windows:
        return [check("Read the Service Control Manager events in Event Viewer.", "eventvwr.msc"),
                change("Repair or reinstall the program that owns the service.")]
    unit = _arg(c.f.get("unit"))
    if not unit:
        return [check("List failed services.", "systemctl --failed")]
    return [
        check("Read this unit's log from that boot.", f"journalctl {c.boot if c.boot != '-b' else '--since -2d'} _SYSTEMD_UNIT={unit} + UNIT={unit} + USER_UNIT={unit} + _SYSTEMD_USER_UNIT={unit}"),
        check("List units that are failing now.", "systemctl --failed; systemctl --user --failed"),
        change("Fix the cause shown in the log, then restart the unit."),
    ]


def _gpu(c: _Ctx) -> list[Solution | None]:
    if c.nvidia or "nvlddmkm" in " ".join(c.raw.evidence).lower():
        return _nvidia(c)
    if c.windows:
        return [check("Open Reliability Monitor and find the matching display event.", "perfmon /rel"),
                c.update("the graphics driver"),
                change("If this began after a driver update, roll it back in Device Manager.", warning=DRIVER_WARNING)]
    return [check("Read the graphics errors from that boot.", c.kernel_log("i915|amdgpu|drm")), c.updates_check(), c.update("the kernel and graphics stack")]


def _mismatch(c: _Ctx) -> list[Solution | None]:
    return [check("Compare the loaded module with the userspace driver.", "cat /proc/driver/nvidia/version; nvidia-smi"),
            change("Reboot so the newly installed module is loaded.", warning="Rebooting closes all applications."),
            c.nvidia_rebuild()]


def _update_failure(c: _Ctx) -> list[Solution | None]:
    if c.windows:
        return [check("Open Windows Update history.", "start ms-settings:windowsupdate-history"),
                change("Run the Windows Update troubleshooter and retry.")]
    hist = {"fedora": "dnf history list", "debian": "tail -50 /var/log/apt/history.log", "arch": "tail -50 /var/log/pacman.log", "suse": "tail -50 /var/log/zypp/history"}.get(c.family or "")
    return [check("Review recent package transactions.", hist) if hist else None,
            change("Retry the update.", warning=DRIVER_WARNING) if not c.family else c.update("the system")]


_BUILDERS = {
    "oom_kill": _oom,
    "nvidia_driver": _nvidia,
    "kernel_oops": _kernel,
    "kernel_alloc_fail": _kernel,
    "gpu_reset": _gpu,
    "app_crash": _app,
    "disk_io": _disk,
    "filesystem_error": _filesystem,
    "service_failed": _service,
    "driver_mismatch": _mismatch,
    "update_failure": _update_failure,
}


def _from_kb(step: Any) -> Solution:
    if isinstance(step, dict):
        if step.get("kind") == "check":
            return check(step["text"], step.get("command"))
        return change(step["text"], step.get("command"), step.get("warning") or CHANGE_WARNING)
    # Unclassified steps are treated as changes.
    return change(str(step))


def build_advice(raw: RawIncident, device: DeviceIdentity, kb_steps: list[Any]) -> list[Solution]:
    builder = _BUILDERS.get(raw.kind)
    steps = [s for s in builder(_Ctx(raw, device)) if s] if builder else [_from_kb(s) for s in kb_steps]
    order = {"check": 0, "info": 1, "change": 2}
    return sorted(steps, key=lambda s: order.get(s.kind, 2))
