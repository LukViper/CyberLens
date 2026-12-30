#!/usr/bin/env python3
"""Convert Wardbeck detector output to flagged test lines and score one definition."""

from __future__ import annotations

import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SPLITS = ROOT / "splits"
OUT = ROOT / "scores"

TRAIN = {"access": 32454, "audit": 2645}


def load_test_lines(kind: str) -> list[str]:
    return (SPLITS / f"{kind}.test.log").read_text(encoding="utf-8", errors="replace").splitlines()


def load_labels(kind: str) -> dict[int, list[str]]:
    raw = json.loads((SPLITS / "labels.json").read_text(encoding="utf-8"))
    source_map = json.loads((SPLITS / f"{kind}.map.json").read_text(encoding="utf-8"))
    suffix = "intranet.hurstwong.wardbeck.info-access.log.1" if kind == "access" else "audit.log"
    file_to_global = {
        item["line"]: item["global_line"]
        for item in source_map
        if item["file"].endswith(suffix)
    }
    labels: dict[int, list[str]] = {}
    for file_line, labs in raw[kind].items():
        global_line = file_to_global.get(int(file_line))
        if global_line is None or global_line <= TRAIN[kind]:
            continue
        labels[global_line - TRAIN[kind]] = list(labs)
    return labels


def incidents(labels: dict[int, list[str]], n_lines: int) -> list[dict]:
    found: list[dict] = []
    open_runs: dict[str, dict] = {}
    for line_no in range(1, n_lines + 1):
        labs = set(labels.get(line_no, []))
        for lab in list(open_runs):
            if lab not in labs:
                found.append(open_runs.pop(lab))
        for lab in labs:
            if lab in open_runs:
                open_runs[lab]["end"] = line_no
                open_runs[lab]["lines"].append(line_no)
            else:
                open_runs[lab] = {"label": lab, "start": line_no, "end": line_no, "lines": [line_no]}
    found.extend(open_runs.values())
    return found


def flag_aminer(kind: str) -> tuple[set[int], list[str]]:
    lines = load_test_lines(kind)
    flagged: set[int] = set()
    unmatched: list[str] = []
    cursor = 0
    current_raw = None
    current_line = None
    path = ROOT / "aminer" / kind / "test.json"
    with path.open(encoding="utf-8") as fh:
        for raw_json in fh:
            if not raw_json.strip():
                continue
            obj = json.loads(raw_json)
            raw_items = obj.get("LogData", {}).get("RawLogData") or []
            if len(raw_items) != 1:
                unmatched.append(f"non-single raw: {raw_items!r}"[:200])
                continue
            raw = raw_items[0]
            if raw == current_raw and current_line is not None:
                flagged.add(current_line)
                continue
            found = None
            for idx in range(cursor, len(lines)):
                if lines[idx] == raw:
                    found = idx
                    break
            if found is None:
                # Some detectors, including EventFrequencyDetector, emit a line after later lines.
                later = [idx for idx, line in enumerate(lines) if line == raw]
                if len(later) == 1:
                    found = later[0]
                else:
                    unmatched.append(raw[:200])
                    continue
            current_raw = raw
            current_line = found + 1
            if found + 1 > cursor:
                cursor = found + 1
            flagged.add(current_line)
    return flagged, unmatched


def flag_cyberlens(kind: str, with_correlation: bool) -> set[int]:
    flagged: set[int] = set()
    with (ROOT / "cyberlens" / "alerts.csv").open(encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            if row["source"] != kind:
                continue
            if not with_correlation and row["rule_hit"] != "True":
                continue
            global_line = int(row["global_line"])
            if global_line <= TRAIN[kind]:
                continue
            flagged.add(global_line - TRAIN[kind])
    return flagged


def score(flagged_by_kind: dict[str, set[int]]) -> dict:
    totals = {
        "test_lines": 0,
        "labeled_lines": 0,
        "flagged_lines": 0,
        "true_positives": 0,
        "false_alerts": 0,
        "incidents": 0,
        "incidents_hit": 0,
    }
    per_kind = {}
    for kind, flagged in flagged_by_kind.items():
        lines = load_test_lines(kind)
        labels = load_labels(kind)
        labeled = set(labels)
        tp = len(flagged & labeled)
        fp = len(flagged - labeled)
        runs = incidents(labels, len(lines))
        hit = sum(1 for run in runs if any(line in flagged for line in run["lines"]))
        precision = tp / len(flagged) if flagged else 0.0
        recall = tp / len(labeled) if labeled else 0.0
        per_kind[kind] = {
            "test_lines": len(lines),
            "labeled_lines": len(labeled),
            "flagged_lines": len(flagged),
            "true_positives": tp,
            "false_alerts": fp,
            "precision": round(precision, 6),
            "line_recall": round(recall, 6),
            "incidents": len(runs),
            "incident_recall": round(hit / len(runs), 6) if runs else 0.0,
            "incidents_hit": hit,
        }
        totals["test_lines"] += len(lines)
        totals["labeled_lines"] += len(labeled)
        totals["flagged_lines"] += len(flagged)
        totals["true_positives"] += tp
        totals["false_alerts"] += fp
        totals["incidents"] += len(runs)
        totals["incidents_hit"] += hit
    precision = totals["true_positives"] / totals["flagged_lines"] if totals["flagged_lines"] else 0.0
    recall = totals["true_positives"] / totals["labeled_lines"] if totals["labeled_lines"] else 0.0
    totals["precision"] = round(precision, 6)
    totals["line_recall"] = round(recall, 6)
    totals["incident_recall"] = round(totals["incidents_hit"] / totals["incidents"], 6) if totals["incidents"] else 0.0
    return {"combined": totals, "per_source": per_kind}


def write_flags(name: str, flagged_by_kind: dict[str, set[int]]) -> None:
    rows = []
    for kind, flagged in flagged_by_kind.items():
        source_map = json.loads((SPLITS / f"{kind}.map.json").read_text(encoding="utf-8"))
        for test_line in sorted(flagged):
            global_line = test_line + TRAIN[kind]
            src = source_map[global_line - 1]
            rows.append(
                {
                    "detector": name,
                    "source": kind,
                    "file": src["file"],
                    "line": src["line"],
                    "global_line": global_line,
                    "test_line": test_line,
                }
            )
    path = OUT / f"{name}_flagged_lines.csv"
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=["detector", "source", "file", "line", "global_line", "test_line"])
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    aminer = {}
    unmatched = {}
    for kind in ("access", "audit"):
        flagged, missing = flag_aminer(kind)
        aminer[kind] = flagged
        unmatched[kind] = missing
    systems = {
        "aminer_wardbeck": aminer,
        "cyberlens": {kind: flag_cyberlens(kind, True) for kind in ("access", "audit")},
        "cyberlens_without_correlation": {kind: flag_cyberlens(kind, False) for kind in ("access", "audit")},
    }
    report = {
        "definitions": {
            "test_lines": "Access lines from the first attack through the end of the concatenated intranet access log, and audit lines from the first audit attack through the end of the intranet audit log.",
            "line_metrics": "A test line is flagged if the detector names that line. Precision and line recall use the AIT line labels.",
            "incident": "A collective anomaly is a maximal run of consecutive test lines that share one attack label. It is detected if at least one of its lines is flagged.",
            "false_alerts": "Flagged test lines that have no AIT attack label.",
        },
        "unmatched_aminer_events": {kind: len(items) for kind, items in unmatched.items()},
        "systems": {},
    }
    for name, flagged in systems.items():
        write_flags(name, flagged)
        report["systems"][name] = score(flagged)
    (OUT / "summary.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
