#!/usr/bin/env python3
"""Score CyberLens alerts against AIT-LDS line labels.

Attack periods and the baseline cutoff are derived from the dataset labels,
so the same scorer can run on any AIT-LDS scenario.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))

from cyberlens.log_context import parse_log_context
from cyberlens.options import PipelineOptions
from cyberlens.pipeline import analyze_text
from cyberlens.preprocess import normalize_ws

def _parse_ts(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%d %H:%M:%S")


def _fmt_ts(value: datetime) -> str:
    return value.strftime("%Y-%m-%d %H:%M:%S")


def _load_labels(path: Path) -> dict[int, list[str]]:
    labels: dict[int, list[str]] = {}
    if not path.exists():
        return labels
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        labels[int(row["line"])] = list(row.get("labels") or [])
    return labels


def _original_line_map(text: str) -> list[int]:
    """Map CyberLens non-empty events back to 1-based file line numbers."""
    mapping: list[int] = []
    for idx, raw in enumerate(text.splitlines(), start=1):
        if normalize_ws(raw).strip():
            mapping.append(idx)
    return mapping


def _find_dataset_root(data_dir: Path) -> Path:
    if (data_dir / "gather").is_dir() and (data_dir / "labels").is_dir():
        return data_dir
    matches = sorted(p for p in data_dir.rglob("gather") if p.is_dir())
    if not matches:
        raise FileNotFoundError(f"No gather/ directory under {data_dir}")
    return matches[0].parent


def _iter_log_files(dataset_root: Path) -> list[Path]:
    gather = dataset_root / "gather"
    files: list[Path] = []
    for path in sorted(gather.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(gather).as_posix()
        if "/logs/apache2/" in f"/{rel}" or rel.endswith("/logs/audit/audit.log") or "/logs/audit/" in f"/{rel}":
            files.append(path)
    return files


def _label_path(dataset_root: Path, log_path: Path) -> Path:
    rel = log_path.relative_to(dataset_root / "gather")
    return dataset_root / "labels" / rel


def _is_alert(event, correlated_ids: set[str]) -> bool:
    if event.event_id in correlated_ids:
        return True
    return bool(event.attacks)


def _paired_error_log(access_path: Path) -> Path | None:
    name = access_path.name
    if "access.log" not in name:
        return None
    error_name = name.replace("access.log", "error.log")
    candidate = access_path.with_name(error_name)
    return candidate if candidate.exists() else None


def _score_events(
    log_path: Path,
    labels: dict[int, list[str]],
    events,
    line_map: list[int],
    correlated: set[str],
) -> tuple[dict, list[dict]]:
    alerts: list[dict] = []
    labeled_hit = 0
    alert_lines = 0
    fp_lines = 0
    raw_lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    n_lines = len(raw_lines)
    labeled_lines = set(labels)
    benign_lines = n_lines - len(labeled_lines)

    for event, orig_line in zip(events, line_map):
        if not _is_alert(event, correlated):
            continue
        ctx = parse_log_context(event.raw_text)
        kinds = sorted({a.kind for a in event.attacks})
        if event.event_id in correlated and "correlation" not in kinds:
            kinds.append("correlation")
        gt = labels.get(orig_line, [])
        verdict = "true_positive" if orig_line in labeled_lines else "false_positive"
        alert_lines += 1
        if verdict == "true_positive":
            labeled_hit += 1
        else:
            fp_lines += 1
        alerts.append(
            {
                "file": str(log_path),
                "line": orig_line,
                "timestamp": ctx.timestamp.isoformat(sep=" ") if ctx.timestamp else "",
                "verdict": verdict,
                "labels": "|".join(gt),
                "kinds": "|".join(kinds),
                "summary": "; ".join(f"{a.kind}:{a.evidence}" for a in event.attacks)[:400],
                "raw": event.raw_text[:500],
            }
        )

    stats = {
        "file": str(log_path),
        "lines": n_lines,
        "labeled_lines": len(labeled_lines),
        "benign_lines": benign_lines,
        "alerts": alert_lines,
        "true_positives": labeled_hit,
        "false_positives": fp_lines,
        "missed_labeled_lines": len(labeled_lines) - labeled_hit,
        "labels": sorted({lab for labs in labels.values() for lab in labs}),
    }
    return stats, alerts


def score_file(
    log_path: Path,
    label_path: Path,
    baseline_until: str,
    data_dir: Path,
) -> tuple[dict, list[dict]]:
    text = log_path.read_text(encoding="utf-8", errors="replace")
    labels = _load_labels(label_path)
    line_map = _original_line_map(text)
    result = analyze_text(
        text,
        data_dir=data_dir,
        options=PipelineOptions(baseline_until=baseline_until),
    )
    correlated = {eid for alert in result.correlations for eid in alert.event_ids}
    return _score_events(log_path, labels, result.events, line_map, correlated)


def score_access_with_error(
    access_path: Path,
    error_path: Path,
    access_labels: Path,
    error_labels: Path,
    baseline_until: str,
    data_dir: Path,
) -> list[tuple[dict, list[dict]]]:
    """Analyze an access log with its error log so scans group by client IP and time."""
    access_text = access_path.read_text(encoding="utf-8", errors="replace")
    error_text = error_path.read_text(encoding="utf-8", errors="replace")
    access_map = _original_line_map(access_text)
    error_map = _original_line_map(error_text)
    combined = access_text
    if combined and not combined.endswith("\n"):
        combined += "\n"
    combined += error_text
    result = analyze_text(
        combined,
        data_dir=data_dir,
        options=PipelineOptions(baseline_until=baseline_until),
    )
    correlated = {eid for alert in result.correlations for eid in alert.event_ids}
    split_at = len(access_map)
    access_events = result.events[:split_at]
    error_events = result.events[split_at:]
    return [
        _score_events(access_path, _load_labels(access_labels), access_events, access_map, correlated),
        _score_events(error_path, _load_labels(error_labels), error_events, error_map, correlated),
    ]


def _carry_timestamps(log_path: Path) -> dict[int, datetime]:
    """Apache error logs often emit raw stderr lines with no timestamp of their own."""
    carried: dict[int, datetime] = {}
    last: datetime | None = None
    pending: list[int] = []
    lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    for idx, raw in enumerate(lines, start=1):
        ctx = parse_log_context(raw)
        if ctx.timestamp is not None:
            last = ctx.timestamp
            carried[idx] = last
            for prev in pending:
                carried[prev] = last
            pending = []
        elif last is not None:
            carried[idx] = last
        else:
            pending.append(idx)
    return carried


def _line_timestamp(log_path: Path, line_no: int, raw: str, cache: dict[str, dict[int, datetime]]) -> datetime | None:
    ctx = parse_log_context(raw)
    if ctx.timestamp is not None:
        return ctx.timestamp
    key = str(log_path)
    if key not in cache:
        cache[key] = _carry_timestamps(log_path)
    return cache[key].get(line_no)


def derive_label_periods(dataset_root: Path, log_files: list[Path]) -> tuple[dict[str, tuple[datetime, datetime]], str | None]:
    """Build attack-period windows and a baseline cutoff from this dataset's labels."""
    spans: dict[str, list[datetime]] = defaultdict(list)
    cache: dict[str, dict[int, datetime]] = {}
    for log_path in log_files:
        labels = _load_labels(_label_path(dataset_root, log_path))
        if not labels:
            continue
        lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
        for line_no, labs in labels.items():
            if line_no < 1 or line_no > len(lines):
                continue
            ts = _line_timestamp(log_path, line_no, lines[line_no - 1], cache)
            if ts is None:
                continue
            for lab in labs:
                spans[lab].append(ts)
    periods = {
        lab: (min(times), max(times))
        for lab, times in spans.items()
        if times
    }
    cutoff = None
    if periods:
        cutoff = _fmt_ts(min(start for start, _end in periods.values()))
    return periods, cutoff


def _period_hits(alerts: list[dict], phases: dict[str, tuple[datetime, datetime]]) -> dict[str, bool]:
    hits = {name: False for name in phases}
    cache: dict[str, dict[int, datetime]] = {}
    for alert in alerts:
        if alert.get("verdict") != "true_positive":
            continue
        ts = None
        if alert["timestamp"]:
            ts = datetime.fromisoformat(alert["timestamp"])
        else:
            path = alert["file"]
            if path not in cache:
                cache[path] = _carry_timestamps(Path(path))
            ts = cache[path].get(int(alert["line"]))
        if ts is None:
            continue
        for name, (start, end) in phases.items():
            # Inclusive end: a single-timestamp label still forms a period.
            if start <= ts <= end:
                hits[name] = True
    return hits


def _label_periods(alerts: list[dict], all_labels: set[str]) -> dict[str, bool]:
    found = {lab: False for lab in all_labels}
    for alert in alerts:
        if alert["verdict"] != "true_positive":
            continue
        for lab in filter(None, alert["labels"].split("|")):
            found[lab] = True
    return found


def run_eval(
    data_dir: Path,
    out_dir: Path,
    baseline_until: str | None,
    log_path: Path | None,
    dataset_name: str | None = None,
) -> dict:
    dataset_root = _find_dataset_root(data_dir)
    logs = _iter_log_files(dataset_root)
    if not logs:
        raise FileNotFoundError(f"No Apache or audit logs under {dataset_root}")

    periods, derived_cutoff = derive_label_periods(dataset_root, logs)
    if not baseline_until:
        baseline_until = derived_cutoff
    if not baseline_until:
        raise ValueError("Could not derive baseline_until from labeled attack lines")

    out_dir.mkdir(parents=True, exist_ok=True)
    kb_dir = ROOT / "data"
    all_alerts: list[dict] = []
    per_file: list[dict] = []
    all_label_names: set[str] = set()

    log_fh = log_path.open("w", encoding="utf-8") if log_path else None
    try:
        def emit(msg: str) -> None:
            print(msg, flush=True)
            if log_fh:
                log_fh.write(msg + "\n")
                log_fh.flush()

        emit(f"dataset_root={dataset_root}")
        emit(f"baseline_until={baseline_until}")
        emit(f"log_files={len(logs)}")
        scored_errors: set[Path] = set()
        for path in logs:
            if path in scored_errors:
                continue
            error_path = _paired_error_log(path)
            if error_path is not None:
                pairs = score_access_with_error(
                    path,
                    error_path,
                    _label_path(dataset_root, path),
                    _label_path(dataset_root, error_path),
                    baseline_until,
                    kb_dir,
                )
                scored_errors.add(error_path)
                scored = pairs
            else:
                scored = [score_file(path, _label_path(dataset_root, path), baseline_until, kb_dir)]
            for stats, alerts in scored:
                per_file.append(stats)
                all_alerts.extend(alerts)
                all_label_names.update(stats["labels"])
                emit(
                    f"{Path(stats['file']).relative_to(dataset_root)} lines={stats['lines']} "
                    f"labeled={stats['labeled_lines']} alerts={stats['alerts']} "
                    f"tp={stats['true_positives']} fp={stats['false_positives']} "
                    f"missed={stats['missed_labeled_lines']}"
                )
    finally:
        if log_fh:
            log_fh.close()

    tp = sum(1 for a in all_alerts if a["verdict"] == "true_positive")
    fp = sum(1 for a in all_alerts if a["verdict"] == "false_positive")
    alert_n = len(all_alerts)
    labeled_total = sum(item["labeled_lines"] for item in per_file)
    labeled_hit = sum(item["true_positives"] for item in per_file)
    benign_total = sum(item["benign_lines"] for item in per_file)
    precision = (tp / alert_n) if alert_n else 0.0
    line_recall = (labeled_hit / labeled_total) if labeled_total else 0.0
    fp_per_1000 = (fp / benign_total * 1000.0) if benign_total else 0.0

    phase_hits = _period_hits(all_alerts, periods)
    phase_recall = (sum(phase_hits.values()) / len(phase_hits)) if phase_hits else 0.0
    label_hits = _label_periods(all_alerts, all_label_names)
    label_period_recall = (sum(label_hits.values()) / len(label_hits)) if label_hits else 0.0

    summary = {
        "dataset": dataset_name or dataset_root.name,
        "precision": round(precision, 6),
        "line_recall": round(line_recall, 6),
        "attack_period_recall": round(phase_recall, 6),
        "label_period_recall": round(label_period_recall, 6),
        "false_alerts_per_1000_benign_lines": round(fp_per_1000, 6),
        "counts": {
            "files": len(per_file),
            "alerts": alert_n,
            "true_positives": tp,
            "false_positives": fp,
            "labeled_lines": labeled_total,
            "labeled_lines_hit": labeled_hit,
            "benign_lines": benign_total,
        },
        "attack_periods": phase_hits,
        "attack_period_windows": {
            name: {"start": _fmt_ts(start), "end": _fmt_ts(end)}
            for name, (start, end) in periods.items()
        },
        "label_periods": label_hits,
        "baseline_until": baseline_until,
        "per_file": per_file,
        "notes": [
            "Attack periods are the time spans of each ground-truth label in this dataset.",
            "attack_period_recall counts a period hit only when a true-positive alert timestamp falls inside that label window.",
            "Precision is alert-line precision against line labels.",
            "Host baseline was fitted only on lines before the first labeled attack timestamp, and rule-hit lines were excluded from the fit.",
        ],
    }

    results = out_dir / "results"
    results.mkdir(parents=True, exist_ok=True)
    (results / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    with (results / "alerts.csv").open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(
            fh,
            fieldnames=["file", "line", "timestamp", "verdict", "labels", "kinds", "summary", "raw"],
        )
        writer.writeheader()
        writer.writerows(all_alerts)
    return summary


def _self_test() -> None:
    """Tiny mock: 4 benign lines, 2 labeled attack lines, 1 missed, 1 false alert."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        gather = root / "gather" / "intranet_server" / "logs" / "apache2"
        labels = root / "labels" / "intranet_server" / "logs" / "apache2"
        gather.mkdir(parents=True)
        labels.mkdir(parents=True)
        log = gather / "access.log"
        lines = [
            '10.0.0.1 - - [23/Jan/2022:07:59:29 +0000] "GET /index.html HTTP/1.1" 200 12 "-" "Mozilla/5.0"',
            '10.0.0.1 - - [23/Jan/2022:08:00:29 +0000] "GET /about.html HTTP/1.1" 200 12 "-" "Mozilla/5.0"',
            '203.0.113.9 - - [24/Jan/2022:03:58:20 +0000] "GET /uploads/shell.php?c=uname+-a HTTP/1.1" 200 12 "-" "Mozilla/5.0"',
            '203.0.113.9 - - [24/Jan/2022:03:58:21 +0000] "GET /quiet-miss HTTP/1.1" 200 12 "-" "Mozilla/5.0"',
            '10.0.0.1 - - [23/Jan/2022:08:01:29 +0000] "GET /search?q=1%27%20OR%201%3D1 HTTP/1.1" 200 12 "-" "Mozilla/5.0"',
            '10.0.0.1 - - [23/Jan/2022:08:02:29 +0000] "GET /contact.html HTTP/1.1" 200 12 "-" "Mozilla/5.0"',
        ]
        log.write_text("\n".join(lines) + "\n", encoding="utf-8")
        (labels / "access.log").write_text(
            '{"line": 3, "labels": ["webshell_cmd"], "rules": {}}\n'
            '{"line": 4, "labels": ["webshell_cmd"], "rules": {}}\n',
            encoding="utf-8",
        )
        out = root / "out"
        summary = run_eval(root, out, None, out / "run.log", dataset_name="mock")
        assert summary["counts"]["true_positives"] >= 1, summary
        assert summary["line_recall"] == 0.5, summary
        assert summary["counts"]["false_positives"] >= 1, summary
        assert summary["attack_period_recall"] > 0, summary
        print("self-test ok", json.dumps({k: summary[k] for k in (
            "precision", "line_recall", "attack_period_recall", "false_alerts_per_1000_benign_lines"
        )}))


def main() -> int:
    parser = argparse.ArgumentParser(description="Run CyberLens on extracted AIT-LDS Apache/audit logs")
    parser.add_argument("--data-dir", type=Path, default=ROOT / "ait" / "data")
    parser.add_argument("--out-dir", type=Path, default=ROOT / "ait")
    parser.add_argument("--baseline-until", default=None, help="Override the cutoff derived from the first labeled attack line")
    parser.add_argument("--dataset-name", default=None)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        _self_test()
        return 0
    summary = run_eval(
        args.data_dir,
        args.out_dir,
        args.baseline_until,
        args.out_dir / "run.log",
        dataset_name=args.dataset_name,
    )
    print(json.dumps({k: summary[k] for k in (
        "precision",
        "line_recall",
        "attack_period_recall",
        "label_period_recall",
        "false_alerts_per_1000_benign_lines",
        "counts",
    )}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
