# CyberLens

Offline-first **NLP** for security log understanding. Vulnerability records are used only after language processing.

## Wedge (MVP)

- Input: Linux syslog / auth-style lines (+ Apache banners)
- Tasks: T1 classify → T2 NER → T3 slots → T4 CPE linking → T5 rank local CVEs → T6 template explanation
- CVE IDs come only from `data/cve_store.json`

See `MVP_CONTRACT.md`, `NLP_Architecture.md`, and `reports/EVAL_REPORT.md`.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,ml,web]"
python scripts/build_real_validation.py --build-real
cyberlens train t2
cyberlens train t5   # optional learning-to-rank ranker
```

## Analyze a log

```bash
cyberlens analyze data/samples/sample_syslog.txt
cyberlens analyze data/samples/sample_syslog.txt --json
cyberlens analyze data/samples/sample_syslog.txt --html report.html
cyberlens analyze data/samples/sample_syslog.txt --ner-backend crf --ranker bm25
```

## Analyst web UI

```bash
cyberlens serve --port 8080
```

Open http://127.0.0.1:8080 — paste log lines and view highlighted entities, links, and CVE candidates.

## AIT-LDS evaluation

```bash
bash run_ait.sh wardbeck
```

These earlier scores are provisional. That run also read Apache error logs, and it scored every host:

| Dataset | Precision | Line recall | Attack period recall | False alerts / 1,000 benign lines |
|---|---|---|---|---|
| russellmitchell (development) | 0.994 | 0.9997 | 0.786 | 0.411 |
| wardbeck (holdout, rules unchanged) | 0.999 | 0.998 | 0.786 | 0.014 |

Wardbeck uses a similar attack chain to russellmitchell. The holdout is a new environment, with the same kinds of attack steps.

Most of the recall comes from HTTP scan correlation. On both datasets, more than 99% of true-positive alerts are lines grouped because one client produced many 403/404 responses or distinct paths in a short window.

Here, attack period recall is the share of ground-truth label windows that contain at least one true-positive alert. Those windows are derived from each dataset's labels. This definition is separate from the period scores in the AIT papers, so the two numbers are not directly comparable.

## Wardbeck comparison

The comparison below uses AIT-LDS v2.0 Wardbeck intranet access and audit logs only. CyberLens is the frozen tag `ait-frozen-eval` (`66bdfbc`) and does not read the error log. AMiner uses the supplied Wardbeck configs and trains only on lines before the first attack. Both systems are scored on the same test lines: access from the first attack through the end of the concatenated intranet access log, and audit from the first audit attack through the end of the intranet audit log.

| System | Precision | Line recall | Incident recall | False alerts |
|---|---:|---:|---:|---:|
| AMiner, Wardbeck configs | 0.999623 | 0.997555 | 22/24 | 2 |
| CyberLens, frozen | 0.999812 | 0.998308 | 24/24 | 1 |
| CyberLens, no correlation | 1.000000 | 0.002256 | 10/24 | 0 |

A line is flagged if the detector names that line. An incident is a maximal run of consecutive test lines that share one attack label, and it counts as detected if any of its lines is flagged. This incident count is provisional: it yields 24 incidents, while the configuration-engine paper table lists 9 access incidents and 3 audit incidents.

AMiner learns only from the normal lines. CyberLens mixes in hand-written rules developed on a similar scenario, and that difference favours CyberLens. On this slice, CyberLens line recall comes almost entirely from HTTP scan correlation.

Comparison outputs:

- `ait/compare/scores/summary.json`
- `ait/compare/scores/aminer_wardbeck_flagged_lines.csv`
- `ait/compare/scores/cyberlens_flagged_lines.csv`
- `ait/compare/scores/cyberlens_without_correlation_flagged_lines.csv`
- `ait/compare/aminer/sample.json`

Earlier full-host outputs:

- `ait/russellmitchell/results/summary.json`
- `ait/russellmitchell/results/alerts.csv`
- `ait/wardbeck/results/summary.json`
- `ait/wardbeck/results/alerts.csv`

## Evaluate baselines

```bash
cyberlens eval
cyberlens eval --ablation
```

Reports are written to `reports/eval_latest.json` and `reports/error_taxonomy.json`. Includes T2 regex vs CRF and T5 BM25 vs LTR comparisons on real validation.

## Refresh local CVE KB (optional)

```bash
python scripts/sync_nvd_cves.py
# or with an NVD API key for higher rate limits:
python scripts/sync_nvd_cves.py --api-key YOUR_KEY
```

Offline inference is unchanged until you re-run analysis; only `cve_store.json` grows.

## Tests

```bash
pytest -q
python scripts/generate_datasets.py --validate-real
```

## Layout

```text
src/cyberlens/     schema + T1–T6 + CLI + HTML report + CRF + LTR + web UI
scripts/           template generator, real validation builder, NVD sync
data/ANNOTATION_GUIDE.md
data/datasets/     template seed (train/dev/test)
data/datasets/real/  independently labeled validation only
data/products.json closed product aliases
data/cve_store.json local CVE snapshot
reports/EVAL_REPORT.md
```

## Data policy

- **Template seed** (`data/datasets/*.jsonl`): trains T1, T2 CRF, and T5 LTR; test split for template metrics.
- **Real validation** (`data/datasets/real/`): never used for training; reported separately in eval.

Regex/gazetteer NER is the default at inference; CRF is trained for baseline comparison (`cyberlens train t2`). When `data/models/t5_ltr.pkl` exists, ranking defaults to LTR (`auto`); use `--ranker bm25` via pipeline options for ablations.
