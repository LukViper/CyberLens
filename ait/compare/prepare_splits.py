#!/usr/bin/env python3
"""Build the paper train/test split for Wardbeck intranet access and audit logs."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DATA = ROOT.parent / "wardbeck-v20" / "data"
OUT = ROOT / "splits"
ACCESS_ORDER = [
    "intranet.hurstwong.wardbeck.info-access.log.5",
    "intranet.hurstwong.wardbeck.info-access.log.4",
    "intranet.hurstwong.wardbeck.info-access.log.3",
    "intranet.hurstwong.wardbeck.info-access.log.2",
    "intranet.hurstwong.wardbeck.info-access.log.1",
]
ACCESS_TRAIN = 32454
AUDIT_TRAIN = 2645


def write_lines(path: Path, lines: list[str]) -> None:
    path.write_text("".join(line if line.endswith("\n") else line + "\n" for line in lines), encoding="utf-8")


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    access_dir = DATA / "gather/intranet_server/logs/apache2"
    access_lines: list[str] = []
    access_map: list[dict] = []
    for name in ACCESS_ORDER:
        path = access_dir / name
        for line_no, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
            access_lines.append(raw)
            access_map.append({"file": str(path), "line": line_no, "global_line": len(access_lines)})
    if len(access_lines) != 42101:
        raise SystemExit(f"unexpected access line count {len(access_lines)}")

    audit_path = DATA / "gather/intranet_server/logs/audit/audit.log"
    audit_lines = audit_path.read_text(encoding="utf-8", errors="replace").splitlines()
    if len(audit_lines) != 2919:
        raise SystemExit(f"unexpected audit line count {len(audit_lines)}")
    audit_map = [
        {"file": str(audit_path), "line": idx, "global_line": idx}
        for idx in range(1, len(audit_lines) + 1)
    ]

    write_lines(OUT / "access.train.log", access_lines[:ACCESS_TRAIN])
    write_lines(OUT / "access.test.log", access_lines[ACCESS_TRAIN:])
    write_lines(OUT / "access.all.log", access_lines)
    write_lines(OUT / "audit.train.log", audit_lines[:AUDIT_TRAIN])
    write_lines(OUT / "audit.test.log", audit_lines[AUDIT_TRAIN:])
    write_lines(OUT / "audit.all.log", audit_lines)
    (OUT / "access.map.json").write_text(json.dumps(access_map) + "\n", encoding="utf-8")
    (OUT / "audit.map.json").write_text(json.dumps(audit_map) + "\n", encoding="utf-8")

    labels = {"access": {}, "audit": {}}
    access_label = DATA / "labels/intranet_server/logs/apache2/intranet.hurstwong.wardbeck.info-access.log.1"
    for raw in access_label.read_text(encoding="utf-8").splitlines():
        row = json.loads(raw)
        labels["access"][str(row["line"])] = row["labels"]
    audit_label = DATA / "labels/intranet_server/logs/audit/audit.log"
    for raw in audit_label.read_text(encoding="utf-8").splitlines():
        row = json.loads(raw)
        labels["audit"][str(row["line"])] = row["labels"]
    (OUT / "labels.json").write_text(json.dumps(labels, indent=2) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "access_train": ACCESS_TRAIN,
                "access_test": len(access_lines) - ACCESS_TRAIN,
                "audit_train": AUDIT_TRAIN,
                "audit_test": len(audit_lines) - AUDIT_TRAIN,
                "access_labeled": len(labels["access"]),
                "audit_labeled": len(labels["audit"]),
            }
        )
    )


if __name__ == "__main__":
    main()
