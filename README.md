# CyberLens

Offline-first **NLP** for security log understanding. Vulnerability records are used only after language processing.

## Wedge (MVP)

- Input: Linux syslog / auth-style lines (+ Apache banners)
- Tasks: T1 classify → T2 NER → T3 slots → T4 CPE linking → T5 rank local CVEs → T6 template explanation
- CVE IDs come only from `data/cve_store.json`

See `MVP_CONTRACT.md` and `NLP_Architecture.md`.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Analyze a log

```bash
cyberlens analyze data/samples/sample_syslog.txt
cyberlens analyze data/samples/sample_syslog.txt --json
cyberlens analyze data/samples/sample_syslog.txt --html report.html
```

## Evaluate baselines

```bash
cyberlens eval
```

## Tests

```bash
pytest -q
```

## Layout

```text
src/cyberlens/     schema + T1–T6 + CLI + HTML report
scripts/           dataset generator
data/products.json closed product aliases
data/cve_store.json local CVE snapshot
data/datasets/     D1–D5 labeled corpora with train/dev/test splits
```
