from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from cyberlens.utility.schema import HealthReport, Incident

# Field names follow UpdateGuard's MatchingProfile so a later adapter can map
# this payload without changing CyberLens NLP analysis or UpdateGuard scanning.
_CATEGORY_MAP = {
    "gpu": "gpu",
    "storage": "storage",
    "wifi": "wifi",
    "application": "other",
    "kernel": "other",
    "os": "other",
    "service": "other",
    "memory": "other",
    "hardware": "chipset",
}

_REVIEW_COMPONENTS = {"gpu", "storage", "wifi", "kernel"}
_KIND_REASON = {
    "kernel_alloc_fail": "Allocation failure",
    "nvidia_driver": "NVIDIA driver errors",
    "gpu_reset": "GPU reset",
    "driver_mismatch": "Driver mismatch",
    "kernel_oops": "Kernel oops",
    "disk_io": "Disk I/O errors",
    "nvme_timeout": "Storage timeout",
}


def _component_key(inc: Incident) -> str | None:
    component = inc.culprit_component
    if component in _REVIEW_COMPONENTS:
        return "gpu" if component == "kernel" and "nvidia" in (inc.culprit or "").lower() else component
    if inc.kind in _KIND_REASON:
        return "gpu" if inc.kind in {"kernel_alloc_fail", "nvidia_driver", "gpu_reset", "driver_mismatch"} else None
    return None


def _reason(incidents: list[Incident]) -> str:
    parts: list[str] = []
    for inc in incidents:
        label = _KIND_REASON.get(inc.kind) or inc.title
        if inc.kind == "nvidia_driver" and inc.facts.get("platform_request_failure"):
            label = "SBIOS assertions"
        if label not in parts:
            parts.append(label)
    joined = " and ".join(parts) if len(parts) <= 2 else ", ".join(parts[:-1]) + f", and {parts[-1]}"
    return f"{joined}; no link to an update established"


def _warnings(report: HealthReport) -> list[dict[str, Any]]:
    grouped: dict[str, list[Incident]] = defaultdict(list)
    for inc in report.incidents:
        key = _component_key(inc)
        if key:
            grouped[key].append(inc)
    warnings: list[dict[str, Any]] = []
    for component, incidents in grouped.items():
        warnings.append(
            {
                "component": component,
                "action": "review_before_update",
                "incident_ids": [inc.incident_id for inc in incidents],
                "confidence": "low",
                "reason": _reason(incidents),
            }
        )
    return warnings


def to_updateguard_payload(report: HealthReport) -> dict[str, Any]:
    device = report.device
    family = device.os_family if device.os_family in {"linux", "windows"} else "other"
    components = []
    for comp in device.components:
        components.append(
            {
                "category": _CATEGORY_MAP.get(comp.category, "other"),
                "bus": comp.bus if comp.vendor_id else "unknown",
                "vendor_name": comp.vendor_name,
                "product_name": comp.product_name,
                "vendor_id": comp.vendor_id,
                "device_id": comp.device_id,
                "subsystem_vendor_id": None,
                "subsystem_device_id": None,
                "driver_name": comp.driver_name,
                "driver_version": comp.driver_version,
                "driver_normalized_version": comp.driver_version,
                "driver_provider": comp.driver_provider or comp.vendor_name,
                "driver_date": comp.driver_date,
                "driver_in_tree": bool(comp.driver_in_tree),
            }
        )
    scanned = report.scanned_at
    try:
        scanned_at = datetime.fromisoformat(scanned.replace("Z", "+00:00"))
    except ValueError:
        scanned_at = datetime.now(timezone.utc)
    return {
        "schema": "cyberlens.updateguard.bridge.v2",
        "producer": "cyberlens.utility",
        "utility_schema": report.schema,
        "matching_profile_hint": {
            "schema_version": 1,
            "scanned_at": scanned_at.isoformat(),
            "os": {
                "family": family,
                "name": device.os_pretty or device.os_name,
                "distro_id": device.distro_id,
                "distro_like": list(device.distro_like),
                "version": device.os_version,
                "version_codename": device.version_codename,
                "display_version": device.os_version if family == "windows" else None,
                "build": device.kernel_or_build if family == "windows" else None,
                "edition": None,
                "kernel_version": device.kernel_or_build if family == "linux" else None,
                "architecture": device.architecture or "unknown",
            },
            "machine_manufacturer": device.manufacturer,
            "machine_model": device.model,
            "machine_family": device.family,
            "bios_version": device.bios_version,
            "cpu_vendor": device.cpu_vendor,
            "cpu_model": device.cpu_model,
            "components": components,
            "packages": [p.to_dict() for p in device.packages],
            "dkms": [p.to_dict() for p in device.dkms],
            "firmware_updates": [f.to_dict() for f in device.firmware_updates],
        },
        "health": {
            "status": report.status,
            "primary_problem": report.primary_problem,
            "incident_count": len(report.incidents),
            "incidents": [
                {
                    "id": inc.incident_id,
                    "kind": inc.kind,
                    "severity": inc.severity,
                    "title": inc.title,
                    "cause": inc.cause,
                    "cause_confidence": inc.cause_confidence,
                    "cause_evidence": inc.cause_evidence,
                    "culprit": inc.culprit,
                    "culprit_component": inc.culprit_component,
                    "culprit_version": inc.culprit_version,
                    "why": inc.why,
                    "count": inc.count,
                    "first_seen": inc.first_seen,
                    "last_seen": inc.last_seen,
                    "search_query": inc.search_query,
                    "solutions": [s.to_dict() for s in inc.solutions],
                    "evidence": list(inc.evidence),
                }
                for inc in report.incidents
            ],
        },
        "updateguard_hints": {
            "holds": [],
            "warnings": _warnings(report),
        },
    }
