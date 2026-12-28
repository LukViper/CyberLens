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

Frozen scores from tag `ait-frozen-eval` (`66bdfbc`):

| Dataset | Precision | Line recall | Attack period recall | False alerts / 1,000 benign lines |
|---|---|---|---|---|
| russellmitchell (development) | 0.994 | 0.9997 | 0.786 | 0.411 |
| wardbeck (holdout, rules unchanged) | 0.999 | 0.998 | 0.786 | 0.014 |

Full outputs:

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
