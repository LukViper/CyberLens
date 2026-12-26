from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from cyberlens.eval import run_eval
from cyberlens.options import PipelineOptions
from cyberlens.pipeline import analyze_file, analyze_text
from cyberlens.redact import mask_secrets
from cyberlens.report import grouped_events, report_summary, write_html
from cyberlens.t2_ner_crf import train_crf
from cyberlens.t5_rank_ltr import train_ltr


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cyberlens",
        description="CyberLens: NLP for security log understanding (offline, no CVE hallucination).",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_an = sub.add_parser("analyze", help="Analyze a log file or stdin")
    p_an.add_argument("path", nargs="?", help="Log file path (omit to read stdin)")
    p_an.add_argument("--json", action="store_true", help="Machine-readable JSON")
    p_an.add_argument("--html", type=Path, default=None, help="Write a span-highlighted HTML report")
    p_an.add_argument("--ner-backend", choices=["auto", "regex", "crf"], default="auto", help="T2 NER backend")
    p_an.add_argument("--ranker", choices=["auto", "bm25", "ltr"], default="auto", help="T5 CVE ranker")
    p_an.add_argument("--show-benign", action="store_true", help="Include benign lines in the analyst report")
    p_an.add_argument("--verbose", action="store_true", help="Print every event instead of a grouped summary")
    p_an.add_argument("--data-dir", type=Path, default=None)
    p_an.add_argument(
        "--baseline-until",
        default=None,
        help="Fit the host baseline only on events before this timestamp (YYYY-MM-DD HH:MM:SS)",
    )

    p_ev = sub.add_parser("eval", help="Run baseline metrics on labeled datasets")
    p_ev.add_argument("--data-dir", type=Path, default=None)
    p_ev.add_argument("--ablation", action="store_true", help="Include ablation profiles on real validation")

    p_tr = sub.add_parser("train", help="Train optional NLP models")
    p_tr.add_argument("task", choices=["t2", "t5"], help="Task to train")
    p_tr.add_argument("--data-dir", type=Path, default=None)
    p_tr.add_argument("--no-silver", action="store_true", help="T2: skip regex silver-label augmentation")

    p_srv = sub.add_parser("serve", help="Run CyberLens backend API and analyst UI")
    p_srv.add_argument("--host", default=None, help="Bind host (defaults to 0.0.0.0 if PORT is set, else 127.0.0.1)")
    p_srv.add_argument("--port", type=int, default=None, help="Bind port (defaults to $PORT or 8080)")
    p_srv.add_argument("--data-dir", type=Path, default=None)
    p_srv.add_argument("--db-path", type=Path, default=None, help="SQLite audit store path")

    args = parser.parse_args(argv)

    if args.cmd == "eval":
        report = run_eval(args.data_dir, ablation=args.ablation)
        print(json.dumps(report, indent=2))
        return 0

    if args.cmd == "train":
        if args.task == "t2":
            info = train_crf(args.data_dir, silver=not args.no_silver)
            print(json.dumps(info, indent=2))
        elif args.task == "t5":
            info = train_ltr(args.data_dir)
            print(json.dumps(info, indent=2))
        return 0

    if args.cmd == "serve":
        from cyberlens.webapp import serve

        serve(host=args.host, port=args.port, data_dir=args.data_dir, db_path=args.db_path)
        return 0

    opts = PipelineOptions(
        ner_backend=args.ner_backend,
        ranker=args.ranker,
        baseline_until=args.baseline_until,
    )
    source = args.path or "stdin"
    if args.path:
        result = analyze_file(Path(args.path), data_dir=args.data_dir, options=opts)
    else:
        result = analyze_text(sys.stdin.read(), data_dir=args.data_dir, options=opts)

    if args.html:
        write_html(
            result,
            args.html,
            source_name=str(source),
            include_benign=args.show_benign,
        )

    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
        return 0

    summary = report_summary(result)
    print(f"KB {result.kb_version}  sha256={result.input_sha256[:16]}…  models {result.model_versions}")
    print()
    print("Summary")
    print(
        f"  lines={summary['lines']}  alerts={summary['alerts']}  "
        f"candidates={summary['candidates']}  correlations={summary['correlations']}  "
        f"attack_lines={summary['attack_lines']}  benign_hidden="
        f"{0 if args.show_benign or args.verbose else summary['benign_hidden']}  "
        f"secrets_masked={summary['secrets_masked']}"
    )
    if result.correlations:
        print()
        print("Correlated activity")
        for alert in result.correlations:
            print(f"  - {alert.kind} from {alert.source_ip}: {alert.summary}")
    print()

    if args.verbose:
        groups = [[pair] for pair in zip(result.events, result.findings)]
        if not args.show_benign:
            from cyberlens.report import correlated_event_ids, event_is_benign

            corr_ids = correlated_event_ids(result)
            groups = [
                group
                for group in groups
                if not event_is_benign(group[0][0], group[0][1], corr_ids)
            ]
    else:
        groups = grouped_events(result, include_benign=args.show_benign)

    if not groups:
        print("No alert or candidate findings.")
        print()

    for group in groups:
        event, finding = group[0]
        print("=" * 72)
        extra = f"  grouped={len(group)}" if len(group) > 1 else ""
        print(
            f"[{event.event_id}] {event.event_type.value}  "
            f"conf={event.event_type_confidence:.2f}  "
            f"status={finding.status.value}  finding_conf={finding.confidence.value}{extra}"
        )
        print(mask_secrets(event.raw_text))
        if len(group) > 1:
            print(f"  ({len(group) - 1} similar lines omitted)")
        if args.verbose and event.entities:
            print("Entities:")
            for e in event.entities:
                print(f"  - {e.type:12} {e.text!r:24} [{e.start}:{e.end}]")
        if event.product_links:
            print("Links:")
            for p in event.product_links:
                print(
                    f"  - {p.mention!r} → {p.product_id} ({p.status.value}, {p.identity.value}) "
                    f"ver={p.version} cpe={p.cpe}"
                )
        if event.attacks:
            print("Attack alerts:")
            for a in event.attacks:
                print(f"  - {a.kind:18} field={a.field:10} evidence={a.evidence!r}")
        print(
            f"Finding {finding.finding_id}  confidence={finding.confidence.value}  "
            "(confidence is not severity)"
        )
        if finding.candidate_cves:
            print("Candidates (local KB only):")
            for c in finding.candidate_cves[:5]:
                print(f"  - {c.cve_id}  score={c.score}  sev={c.severity}  {c.reasons}")
        else:
            print("Candidates: none")
        if args.verbose:
            print()
            print(mask_secrets(finding.explanation))
        print()

    notable = [
        w
        for w in result.warnings
        if w.startswith("Correlation ")
        or "Attack pattern detected" in w
        or "Vulnerability intelligence unavailable" in w
        or w == "No input lines"
    ]
    if notable:
        print("Warnings:")
        for w in notable:
            print(f"  - {mask_secrets(w)}")
    elif result.warnings and args.verbose:
        print("Warnings:")
        for w in result.warnings:
            print(f"  - {mask_secrets(w)}")
    if args.html:
        print(f"Wrote HTML report: {args.html}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
