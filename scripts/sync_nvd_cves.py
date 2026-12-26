#!/usr/bin/env python3
"""Fetch recent CVEs from NVD API 2.0 for the closed CyberLens product set."""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def _load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _severity(metrics: dict) -> str:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        block = metrics.get(key)
        if not block:
            continue
        entry = block[0] if isinstance(block, list) else block
        data = entry.get("cvssData", entry)
        base = data.get("baseSeverity") or data.get("baseScore")
        if isinstance(base, str):
            return base.upper()
        if isinstance(base, (int, float)):
            if base >= 9:
                return "CRITICAL"
            if base >= 7:
                return "HIGH"
            if base >= 4:
                return "MEDIUM"
            return "LOW"
    return "UNKNOWN"


def _cvss(metrics: dict) -> float | None:
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        block = metrics.get(key)
        if not block:
            continue
        entry = block[0] if isinstance(block, list) else block
        data = entry.get("cvssData", entry)
        score = data.get("baseScore")
        if score is not None:
            return float(score)
    return None


def _cwe(weaknesses: list) -> str | None:
    for w in weaknesses or []:
        for d in w.get("description", []):
            val = d.get("value", "")
            if val.startswith("CWE-"):
                return val.split(",")[0].strip()
    return None


def _version_tokens(text: str) -> list[str]:
    return re.findall(r"\d+(?:\.\d+)*[a-zA-Z]?(?:p\d+)?", text)


def _map_cve(item: dict, product_id: str) -> dict | None:
    cve = item.get("cve", {})
    cve_id = cve.get("id")
    if not cve_id:
        return None
    desc = ""
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            desc = d.get("value", "")
            break
    metrics = cve.get("metrics", {})
    configs = cve.get("configurations", [])
    versions: list[str] = []
    vmin = vmax = None
    for cfg in configs or []:
        for node in cfg.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if not match.get("vulnerable", True):
                    continue
                crit = match.get("criteria", "")
                if product_id.replace("_", "") not in crit.replace("_", "").lower():
                    continue
                ver = match.get("versionStartIncluding") or match.get("versionEndIncluding")
                if ver:
                    versions.append(ver)
                if match.get("versionStartIncluding"):
                    vmin = match["versionStartIncluding"]
                if match.get("versionEndIncluding"):
                    vmax = match["versionEndIncluding"]
    if not versions:
        versions = _version_tokens(desc)[:3]
    return {
        "cve_id": cve_id,
        "product_id": product_id,
        "description": desc[:500] if desc else cve_id,
        "affected_versions": sorted(set(versions))[:8],
        "version_min": vmin,
        "version_max": vmax,
        "severity": _severity(metrics),
        "cwe": _cwe(cve.get("weaknesses", [])),
        "cvss": _cvss(metrics),
    }


def _fetch_cpe(cpe: str, api_key: str | None, delay: float) -> list[dict]:
    params = {"cpeName": cpe, "resultsPerPage": 100}
    url = NVD_URL + "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"User-Agent": "CyberLens-NVD-Sync/1.0"})
    if api_key:
        req.add_header("apiKey", api_key)
    time.sleep(delay)
    with urllib.request.urlopen(req, timeout=60) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    return payload.get("vulnerabilities", [])


def sync(data_dir: Path | None = None, *, api_key: str | None = None, delay: float = 0.6) -> dict:
    root = data_dir or DATA
    products = _load_json(root / "products.json")
    existing = _load_json(root / "cve_store.json")
    by_id = {c["cve_id"]: c for c in existing}
    added = updated = 0
    errors: list[str] = []

    for prod in products:
        cpe = prod.get("cpe")
        pid = prod["product_id"]
        if not cpe:
            continue
        try:
            vulns = _fetch_cpe(f"{cpe}:*:*:*:*:*:*:*:*", api_key, delay)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            errors.append(f"{pid}: {exc}")
            continue
        for item in vulns:
            rec = _map_cve(item, pid)
            if not rec:
                continue
            if rec["cve_id"] in by_id:
                updated += 1
            else:
                added += 1
            by_id[rec["cve_id"]] = rec

    merged = sorted(by_id.values(), key=lambda c: c["cve_id"])
    cve_path = root / "cve_store.json"
    cve_path.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")

    meta_path = root / "kb_meta.json"
    meta = _load_json(meta_path) if meta_path.exists() else {}
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    meta.update(
        {
            "version": f"{stamp}-nvd-sync",
            "source": "Curated closed set merged with NVD API 2.0 snapshot",
            "product_count": len(products),
            "cve_count": len(merged),
            "synced_at": datetime.now(timezone.utc).isoformat(),
        }
    )
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    return {
        "cve_total": len(merged),
        "added": added,
        "updated": updated,
        "errors": errors,
        "kb_version": meta["version"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync NVD CVEs for closed product set")
    parser.add_argument("--data-dir", type=Path, default=None)
    parser.add_argument("--api-key", default=None, help="NVD API key (optional, raises rate limit)")
    parser.add_argument("--delay", type=float, default=0.6, help="Seconds between NVD requests")
    args = parser.parse_args()
    info = sync(args.data_dir, api_key=args.api_key, delay=args.delay)
    print(json.dumps(info, indent=2))
    if info["errors"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
