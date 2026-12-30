from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


UTILITY_SCHEMA = "cyberlens.device_health.v1"
UTILITY_VERSION = "0.3.0"


@dataclass
class PackageInfo:
    name: str
    version: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FirmwareUpdateHint:
    device_name: str
    available_version: str
    vendor: str | None = None
    current_version: str | None = None
    summary: str | None = None
    release_date: str | None = None
    details_url: str | None = None
    source: str = "lvfs (via local fwupd)"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ComponentInfo:
    category: str
    vendor_name: str | None = None
    product_name: str | None = None
    vendor_id: str | None = None
    device_id: str | None = None
    driver_name: str | None = None
    driver_version: str | None = None
    driver_provider: str | None = None
    driver_date: str | None = None
    driver_in_tree: bool = False
    bus: str = "pci"
    userspace_version: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DeviceIdentity:
    platform: str
    os_family: str
    os_name: str | None = None
    os_version: str | None = None
    os_pretty: str | None = None
    distro_id: str | None = None
    kernel_or_build: str | None = None
    architecture: str | None = None
    manufacturer: str | None = None
    model: str | None = None
    family: str | None = None
    bios_version: str | None = None
    bios_date: str | None = None
    distro_like: list[str] = field(default_factory=list)
    version_codename: str | None = None
    cpu_vendor: str | None = None
    cpu_model: str | None = None
    components: list[ComponentInfo] = field(default_factory=list)
    packages: list[PackageInfo] = field(default_factory=list)
    dkms: list[PackageInfo] = field(default_factory=list)
    firmware_updates: list[FirmwareUpdateHint] = field(default_factory=list)
    # Filesystems, swap devices, memory size, and package family of this system.
    system: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["components"] = [c.to_dict() if isinstance(c, ComponentInfo) else c for c in self.components]
        d["packages"] = [p.to_dict() if isinstance(p, PackageInfo) else p for p in self.packages]
        d["dkms"] = [p.to_dict() if isinstance(p, PackageInfo) else p for p in self.dkms]
        d["firmware_updates"] = [
            f.to_dict() if isinstance(f, FirmwareUpdateHint) else f for f in self.firmware_updates
        ]
        return d

    def search_terms(self) -> list[str]:
        terms: list[str] = []
        for value in (
            self.manufacturer,
            self.model,
            self.family,
            self.os_pretty or self.os_name,
            self.os_version,
            self.kernel_or_build,
            self.bios_version,
        ):
            if value:
                terms.append(str(value))
        for comp in self.components:
            for value in (comp.product_name, comp.driver_name, comp.driver_version):
                if value:
                    terms.append(str(value))
        seen: set[str] = set()
        out: list[str] = []
        for term in terms:
            key = term.lower()
            if key in seen:
                continue
            seen.add(key)
            out.append(term)
        return out


@dataclass
class LogRecord:
    source: str
    message: str
    timestamp: str | None = None
    process: str | None = None
    priority: str | None = None
    raw: str | None = None
    boot_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Solution:
    text: str
    source: str
    url: str | None = None
    title: str | None = None
    # "check" is read-only, "change" alters the system, "info" is a reference.
    kind: str = "info"
    command: str | None = None
    warning: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Incident:
    incident_id: str
    kind: str
    severity: str
    title: str
    cause: str
    culprit: str
    culprit_component: str | None
    culprit_version: str | None
    why: str
    evidence: list[str]
    first_seen: str | None
    last_seen: str | None
    count: int
    search_query: str
    solutions: list[Solution] = field(default_factory=list)
    web_sources: list[dict[str, str]] = field(default_factory=list)
    # "confirmed", "likely", or "unknown", with the log line that supports it.
    cause_confidence: str = "unknown"
    cause_evidence: str | None = None
    facts: dict[str, Any] = field(default_factory=dict)
    missing: list[str] = field(default_factory=list)
    # Other incidents tied to this one by shared evidence such as a PID or unit.
    related: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["solutions"] = [s.to_dict() if isinstance(s, Solution) else s for s in self.solutions]
        return d


@dataclass
class HealthReport:
    schema: str
    utility_version: str
    scanned_at: str
    platform: str
    online: bool
    device: DeviceIdentity
    sources_read: list[str]
    warnings: list[str]
    records_examined: int
    incidents: list[Incident]
    status: str
    lookback_hours: int = 48
    primary_problem: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "utility_version": self.utility_version,
            "scanned_at": self.scanned_at,
            "platform": self.platform,
            "online": self.online,
            "device": self.device.to_dict(),
            "sources_read": list(self.sources_read),
            "warnings": list(self.warnings),
            "records_examined": self.records_examined,
            "lookback_hours": self.lookback_hours,
            "status": self.status,
            "primary_problem": self.primary_problem,
            "incidents": [i.to_dict() for i in self.incidents],
        }
