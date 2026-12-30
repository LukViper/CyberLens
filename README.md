# CyberLens

CyberLens is an offline-first Python application for understanding system logs. Its **NLP** pipeline normalizes security events, extracts entities, links software to known products, and ranks candidate CVEs. Vulnerability records are used only after language processing. A separate device health utility diagnoses crashes on the computer it runs on.

**Download the device health app:** [cyberlens-download.vercel.app](https://cyberlens-download.vercel.app)

New contributors and coding agents should start with [docs/AI_HANDOVER.md](docs/AI_HANDOVER.md).

## Key features

- Six-stage NLP pipeline: T1 classify → T2 NER → T3 slots → T4 CPE linking → T5 rank local CVEs → T6 template explanation.
- CVE IDs come only from `data/cve_store.json`.
- Web, host, audit, DNS, baseline, and Sigma-subset attack detection with multi-event correlation.
- CLI, JSON, and HTML reports, a local analyst web UI, and a REST API with SQLite history.
- Evaluation harness with ablations and AIT-LDS benchmarking.
- Read-only device health inspection with desktop and browser dashboards and an optional AI assistant.

## Technology stack

Python 3.10+ with no required third-party packages. Optional: Flask, scikit-learn, sklearn-crfsuite, pytest. Storage uses SQLite and JSON files. Interfaces use Tkinter and plain HTML and JavaScript.

## Project status

Research prototype, version 0.1.0, for local single-user use. The security pipeline works. Windows inspection, the AI assistant, NVD sync, and the AIT comparison are partial. The server has no authentication, so keep it bound to `127.0.0.1`. See [docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md) and [docs/KNOWN_ISSUES_AND_ROADMAP.md](docs/KNOWN_ISSUES_AND_ROADMAP.md).

## Documentation

| Document | Contents |
| --- | --- |
| [AI_HANDOVER.md](docs/AI_HANDOVER.md) | Briefing for a new coding agent |
| [PROJECT_OVERVIEW.md](docs/PROJECT_OVERVIEW.md) | Purpose, users, scope, maturity |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components and data flow |
| [IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md) | Status of each feature |
| [TECHNICAL_REFERENCE.md](docs/TECHNICAL_REFERENCE.md) | CLI, API, schemas, configuration |
| [DEVELOPMENT_SETUP.md](docs/DEVELOPMENT_SETUP.md) | Setup, testing, troubleshooting |
| [DEPLOYMENT.md](docs/DEPLOYMENT.md) | Running and recovering the service |
| [DECISIONS_AND_HISTORY.md](docs/DECISIONS_AND_HISTORY.md) | Design decisions and evolution |
| [KNOWN_ISSUES_AND_ROADMAP.md](docs/KNOWN_ISSUES_AND_ROADMAP.md) | Bugs, risks, priorities |
| [CHANGELOG.md](docs/CHANGELOG.md) | Milestones from Git history |

Original design documents: `MVP_CONTRACT.md`, `system_specification.md`, `System_rules.md`, `NLP_Architecture.md`, `Development_workflow.md`, and `reports/EVAL_REPORT.md`.

## Quick start

```bash
git clone https://github.com/LukViper/CyberLens.git
cd CyberLens
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,ml,web]"
cyberlens train t2
cyberlens train t5   # optional learning-to-rank ranker
cyberlens eval       # creates the report one test expects
```

Use an editable install so the package can find `data/`.

## Original MVP scope

- Input: Linux syslog / auth-style lines (+ Apache banners). Apache access and error logs, auditd, dnsmasq, and firewall lines were added later.
- Tasks: T1–T6 as listed above.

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

Open http://127.0.0.1:8080 to paste log lines and view highlighted entities, links, and CVE candidates. The REST API is under `/api/`.

## AIT-LDS evaluation

```bash
bash run_ait.sh wardbeck
```

This command overwrites the published results under `ait/wardbeck/`.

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

Reports are written to `reports/eval_latest.json` and `reports/error_taxonomy.json`. Includes T2 regex vs CRF and T5 BM25 vs LTR comparisons on real validation. Current figures are in [docs/TECHNICAL_REFERENCE.md](docs/TECHNICAL_REFERENCE.md).

## Refresh local CVE KB (optional)

```bash
python scripts/sync_nvd_cves.py
# or with an NVD API key for higher rate limits:
python scripts/sync_nvd_cves.py --api-key YOUR_KEY
```

**Caution:** this rewrites `data/cve_store.json` and `data/kb_meta.json`, can replace curated records, and handles version ranges incompletely. Try it on a copy with `--data-dir` first.

## Device health utility (Linux and Windows)

Read-only inspection of this machine's logs. The scan reads the journal across recent boots, crash dumps, or Windows Event Log. Each cause is labeled confirmed, likely, or unknown and cites its log line. Out-of-memory kills include the victim, swap state, and the largest memory users. Suggested steps fit the detected distro, filesystem, and swap, with read-only checks first. It is separate from `analyze`. Windows support has only been tested with fixtures.

To rebuild the downloadable zip after changing the app, run `python scripts/build_release.py`.

```bash
cyberlens app                       # desktop dashboard: scan logs, show problems, ask the AI companion
cyberlens app --browser             # serves the dashboard at http://127.0.0.1:8090/app
cyberlens inspect
cyberlens inspect --json
cyberlens inspect --online          # web lookup using device, model, and versions
cyberlens inspect --updateguard     # payload shaped for a later UpdateGuard adapter
cyberlens inspect --log-file path/to/logs.txt --offline
cyberlens chat --scan "What should I fix first?"
```

Each user runs CyberLens on their own computer. The dashboard scans that computer's logs, lists the problems, and the AI companion troubleshoots the selected problem in the same window.

Optional AI uses your own key (BYOK). Set it in the app under **Set up assistant** (or **Settings** in the assistant panel), or with `CYBERLENS_AI_API_KEY`, `CYBERLENS_AI_PROVIDER`, `CYBERLENS_AI_MODEL`, and `CYBERLENS_AI_BASE_URL`. Supported providers: OpenAI, OpenRouter, Groq, Ollama, Anthropic, or any OpenAI-compatible endpoint. The assistant explains fixes; it does not change the system. The key is stored in plain text in the user config directory with owner-only permissions and is never returned in full by the API.

**Security warning:** while `cyberlens serve` or `cyberlens app --browser` is running, other websites open in your browser may be able to reach the local API and misuse a stored key. See SEC-1 in [docs/KNOWN_ISSUES_AND_ROADMAP.md](docs/KNOWN_ISSUES_AND_ROADMAP.md).

Python entry points for another project:

```python
from cyberlens.utility import inspect_device, to_updateguard_payload

report = inspect_device(online=True)
payload = to_updateguard_payload(report)
```

The utility only reads logs and identity. It never installs drivers, edits system files, or changes UpdateGuard. `cyberlens inspect` exits `1` when a crash or discrepancy is found, and `0` when the readable logs are clean.

## Tests

```bash
CYBERLENS_CONFIG_DIR="$(mktemp -d)" pytest -q
python scripts/generate_datasets.py --validate-real
```

## Layout

```text
src/cyberlens/           schema + T1–T6 + detectors + CLI + reports + web API
src/cyberlens/utility/   device health utility
scripts/                 template generator, real validation builder, NVD sync
tests/                   pytest suite and fixtures
docs/                    handover documentation
packaging/               launchers for the downloadable app
website/                 download website served by Vercel
ait/                     AIT-LDS results and comparison
data/ANNOTATION_GUIDE.md
data/datasets/           template seed (train/dev/test)
data/datasets/real/      validation only
data/products.json       closed product aliases
data/cve_store.json      local CVE snapshot
data/sigma/              Sigma-subset rules
data/device_solutions.json  device diagnosis templates
reports/EVAL_REPORT.md
```

## Data policy

- **Template seed** (`data/datasets/*.jsonl`): trains T1, T2 CRF, and T5 LTR; test split for template metrics.
- **Real validation** (`data/datasets/real/`): never read for training; reported separately in eval. Some of its rows repeat template text (see EVAL-1 in the known issues). Regenerate with `python scripts/build_real_validation.py --build-real`.

Regex/gazetteer NER is the default at inference; CRF is trained for baseline comparison (`cyberlens train t2`). When `data/models/t5_ltr.pkl` exists, ranking defaults to LTR (`auto`); use `--ranker bm25` for ablations.
