from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path


def _data_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "data"


@dataclass
class Product:
    product_id: str
    vendor: str
    name: str
    cpe: str
    aliases: list[str]


@dataclass
class CveRecord:
    cve_id: str
    product_id: str
    description: str
    affected_versions: list[str]
    version_min: str | None
    version_max: str | None
    severity: str
    cwe: str | None
    cvss: float | None


class KnowledgeBaseError(Exception):
    """Raised when the local KB snapshot cannot be loaded."""


class KnowledgeBase:
    """Local CPE/CVE snapshot. CVE IDs may only come from this store."""

    def __init__(self, data_dir: Path | None = None) -> None:
        root = data_dir or _data_dir()
        products_path = root / "products.json"
        cve_path = root / "cve_store.json"
        meta_path = root / "kb_meta.json"

        if not products_path.exists() or not cve_path.exists():
            raise KnowledgeBaseError(
                "Vulnerability intelligence unavailable: missing products.json or cve_store.json"
            )
        try:
            products_raw = json.loads(products_path.read_text(encoding="utf-8"))
            cve_raw = json.loads(cve_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            raise KnowledgeBaseError(
                "Vulnerability intelligence unavailable: KB files unreadable"
            ) from exc
        meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}

        self.version: str = meta.get("version", "kb-unversioned")
        self.available: bool = True
        self.products: list[Product] = [Product(**p) for p in products_raw]
        self.cves: list[CveRecord] = [CveRecord(**c) for c in cve_raw]
        self._cve_ids = {c.cve_id for c in self.cves}
        self._by_product: dict[str, list[CveRecord]] = {}
        for cve in self.cves:
            self._by_product.setdefault(cve.product_id, []).append(cve)

    def known_cve(self, cve_id: str) -> bool:
        return cve_id in self._cve_ids

    def cves_for_product(self, product_id: str) -> list[CveRecord]:
        return list(self._by_product.get(product_id, []))

    def get_cve(self, cve_id: str) -> CveRecord | None:
        for cve in self.cves:
            if cve.cve_id == cve_id:
                return cve
        return None
