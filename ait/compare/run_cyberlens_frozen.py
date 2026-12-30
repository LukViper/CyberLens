#!/usr/bin/env python3
"""Run frozen CyberLens on Wardbeck intranet access and audit logs only."""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

FROZEN = Path("/home/luk_viper/CyberLens/.eval-frozen")
sys.path.insert(0, str(FROZEN / "src"))

from cyberlens.log_context import parse_log_context
from cyberlens.options import PipelineOptions
from cyberlens.pipeline import analyze_text
from cyberlens.preprocess import normalize_ws

ROOT = Path(__file__).resolve().parent
SPLITS = ROOT / "splits"
OUT = ROOT / "cyberlens"
KB = FROZEN / "data"


def original_line_map(text: str) -> list[int]:
    mapping: list[int] = []
    for idx, raw in enumerate(text.splitlines(), start=1):
        if normalize_ws(raw).strip():
            mapping.append(idx)
    return mapping


def run_one(kind: str, baseline_until: str) -> list[dict]:
    text = (SPLITS / f"{kind}.all.log").read_text(encoding="utf-8", errors="replace")
    source_map = json.loads((SPLITS / f"{kind}.map.json").read_text(encoding="utf-8"))
    line_map = original_line_map(text)
    result = analyze_text(
        text,
        data_dir=KB,
        options=PipelineOptions(baseline_until=baseline_until),
    )
    correlated = {eid for alert in result.correlations for eid in alert.event_ids}
    rows = []
    for event, global_line in zip(result.events, line_map):
        rule_hit = bool(event.attacks)
        corr_hit = event.event_id in correlated
        if not rule_hit and not corr_hit:
            continue
        src = source_map[global_line - 1]
        ctx = parse_log_context(event.raw_text)
        kinds = sorted({hit.kind for hit in event.attacks})
        if corr_hit and "correlation" not in kinds:
            kinds.append("correlation")
        rows.append(
            {
                "source": kind,
                "file": src["file"],
                "line": src["line"],
                "global_line": global_line,
                "timestamp": ctx.timestamp.isoformat(sep=" ") if ctx.timestamp else "",
                "rule_hit": rule_hit,
                "correlation_hit": corr_hit,
                "kinds": "|".join(kinds),
                "raw": event.raw_text,
            }
        )
    return rows


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    rows = []
    rows.extend(run_one("access", "2022-01-23 12:11:07"))
    rows.extend(run_one("audit", "2022-01-23 12:55:01"))
    fields = [
        "source",
        "file",
        "line",
        "global_line",
        "timestamp",
        "rule_hit",
        "correlation_hit",
        "kinds",
        "raw",
    ]
    with (OUT / "alerts.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    flagged = {
        "with_correlation": [
            {"source": row["source"], "file": row["file"], "line": row["line"], "global_line": row["global_line"]}
            for row in rows
        ],
        "without_correlation": [
            {"source": row["source"], "file": row["file"], "line": row["line"], "global_line": row["global_line"]}
            for row in rows
            if row["rule_hit"]
        ],
    }
    (OUT / "flagged_lines.json").write_text(json.dumps(flagged, indent=2) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "alerts_with_correlation": len(flagged["with_correlation"]),
                "alerts_without_correlation": len(flagged["without_correlation"]),
            }
        )
    )


if __name__ == "__main__":
    main()
