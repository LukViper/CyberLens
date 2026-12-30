# CyberLens Architecture

This document describes the code as audited on 2026-12-30. The root file `NLP_Architecture.md` describes the original design intent only.

## 1. System overview

CyberLens is a single Python process. One CLI dispatches to two subsystems that share only the `mask_secrets` helper and, in web mode, the same Flask app.

```mermaid
flowchart TD
    CLI["cyberlens CLI (cli.py)"]
    subgraph SEC["Security analysis"]
        WEB["Flask app (webapp.py)"]
        API["REST API (api.py)"]
        PIPE["analyze_text (pipeline.py)"]
        REP["Reporting (report.py)"]
        EVAL["Evaluation (eval.py)"]
        DB[("SQLite RunStore")]
        KB[("data/*.json, data/sigma, data/datasets")]
    end
    subgraph DEV["Device health"]
        DESK["Tkinter DesktopDashboard"]
        SESS["DashboardSession"]
        DAPI["Device API (device_api.py)"]
        DUI["Browser page (device_ui.py)"]
        INS["inspect_device (utility/inspect.py)"]
        CHAT["AI chat (utility/ai_chat.py)"]
        CFG[("byok.json and last_health_report.json")]
    end
    CLI --> PIPE
    CLI --> EVAL
    CLI --> WEB
    CLI --> DESK
    CLI --> INS
    CLI --> CHAT
    WEB --> API
    WEB --> PIPE
    WEB --> DAPI
    API --> PIPE
    API --> DB
    API --> EVAL
    PIPE --> KB
    PIPE --> REP
    DESK --> SESS
    SESS --> INS
    SESS --> CHAT
    DUI --> DAPI
    DAPI --> INS
    DAPI --> CHAT
    CHAT --> CFG
```

## 2. Security analysis pipeline

Entry points: `analyze_text(text, kb=None, data_dir=None, options=None)` and `analyze_file(path, ...)` in `src/cyberlens/pipeline.py`.

```mermaid
flowchart TD
    IN["Log text"] --> SPLIT["split_lines and SHA-256"]
    SPLIT --> JOIN["join_audit_lines"]
    SPLIT --> T1["T1 normalize_event"]
    T1 --> T2["T2 extract_entities"]
    T2 --> T3["T3 extract_product_version_slots"]
    T3 --> T4["T4 link_products"]
    T4 --> EV["NormalizedEvent list"]
    JOIN --> RULES
    EV --> RULES["Rule pass: attack, host, DNS, Sigma"]
    RULES --> FIT["fit_baseline on rule-clean lines"]
    FIT --> SCORE["score_event and dedupe hits"]
    SCORE --> T5["T5 rank_cves"]
    T5 --> GUARD["kb.known_cve guard"]
    GUARD --> T6["T6 confidence, status, explanation"]
    T6 --> CORR["correlate"]
    CORR --> OUT["AnalysisResult"]
```

### Stages

| Stage | Module | Behavior |
| --- | --- | --- |
| Setup | `pipeline.py` | Refits the global T1 classifier from D1 train/dev rows and reloads the KB on every call. A missing KB adds a warning and analysis continues. |
| Split | `preprocess.py` | One event per non-empty line. Tabs become spaces. |
| T1 | `t1_normalize.py` | Format rules, then keyword cues, then a TF–IDF centroid classifier. Confidence below 0.58 gives `UNRESOLVED`. |
| T2 | `t2_ner.py`, `t2_ner_crf.py` | Regex and gazetteer by default. CRF only with `ner_backend="crf"`, falling back to regex when CRF returns nothing. |
| T3 | `t3_slots.py` | Adds software and version spans for adjacent name/version patterns. |
| T4 | `t4_link.py` | Longest alias match, substring fuzzy match, and process-to-product inference. Binds the nearest version within 28 characters. |
| Context | `log_context.py`, `http_parse.py`, `audit_parse.py` | Source IP, timestamp, host, HTTP fields, and joined audit records. |
| Rules | `attack_detect.py`, `host_detect.py`, `dns_detect.py`, `sigma_engine.py` | Produce `AttackHit` objects. |
| Baseline | `baseline.py` | Per-host frequency model fitted inside each call. |
| T5 | `t5_rank.py`, `t5_rank_ltr.py` | Evidence gate, then BM25 or logistic LTR. |
| T6 | `t6_explain.py` | Ordinal confidence, finding status, template explanation. |
| Correlation | `correlate.py` | Groups events by source IP in fixed windows and upgrades `insufficient` findings to `alert`. |

### Finding decision

| Condition | Confidence | Status |
| --- | --- | --- |
| Attack hits and no CVEs | `HIGH` | `alert` |
| No linked product or no CVEs | `INSUFFICIENT` | `insufficient` |
| Only inferred links | `LOW` | `candidate` |
| Compatible version, observed link with version, T1 confidence ≥ 0.55 | `HIGH` | `confirmed` |
| Same, with lower T1 confidence | `MEDIUM` | `candidate` |
| Otherwise | `LOW` | `candidate` |

`selected_candidate` is the top CVE unless the status is `insufficient` or `alert`.

### State inside the pipeline

The pipeline is batch-only. `events[i]` always corresponds to `findings[i]`; the CLI, report, correlation, and AIT scorers rely on this. Process-global state exists in `t1_normalize._GLOBAL` and in `lru_cache` loaders for the gazetteer and pickled models. Event IDs are random 8-character UUID prefixes, so only `input_sha256` is stable across runs.

## 3. Device health pipeline

Entry point: `inspect_device(...)` in `src/cyberlens/utility/inspect.py`.

```mermaid
flowchart TD
    START["inspect_device"] --> ID["collect_identity"]
    ID --> INV["inventory: CPU, packages, DKMS, fwupd, filesystem, swap"]
    ID --> SRC{"Log source"}
    SRC -->|"live Linux"| LX["collect_linux_logs"]
    SRC -->|"live Windows"| WIN["collect_windows_logs"]
    SRC -->|"supplied text or XML"| SUP["parse_plain_log or parse_windows_events_xml"]
    LX --> DET["detect_incidents"]
    WIN --> DET
    SUP --> DET
    OOM["parse_oom_events"] --> DET
    DET --> DIAG["diagnose_incidents"]
    ADV["build_advice"] --> DIAG
    SOL[("data/device_solutions.json")] --> DIAG
    DIAG -->|"online=True"| SCR["scrape_solutions"]
    DIAG --> PRIM["identify_primary_problem"]
    SCR --> PRIM
    PRIM --> HR["HealthReport"]
    HR --> TXT["format_user_report"]
    HR --> BR["to_updateguard_payload"]
    HR --> SAVE["save_last_report"]
    SAVE --> AI["chat_about_report"]
```

- All subprocesses go through `LiveRunner` in `utility/runner.py`, which checks the executable name against `ALLOWED_COMMANDS`.
- `runner`, `fetcher`, `sys_root`, and `opener` are injectable for tests.
- Identity is always collected from the host, even when logs are supplied.
- Code extracts facts and assesses causes. The AI receives those facts and only explains them.
- Incidents are linked only by a shared PID, systemd unit, or device. Closeness in time alone never links them.
- Status is `crash_found`, `discrepancy_found`, or `clean`.
- Persistence of the report is done by callers (CLI, device API, `DashboardSession`), not by `inspect_device`.

## 4. Frontend architecture

There is no JavaScript build step or framework.

| Surface | File | Model |
| --- | --- | --- |
| Analyst UI at `/` | `src/cyberlens/webapp.py` | Server-rendered HTML string with placeholder substitution. A form POST re-renders the page with `render_html_fragment`. It does not call the REST API. |
| Static report | `src/cyberlens/report.py` | Self-contained HTML with escaped text and `<mark>` spans. |
| Browser device dashboard at `/app` | `src/cyberlens/device_ui.py` | One HTML string with inline CSS and vanilla JS. Client state is `{report, selected, history}`. Uses `fetch` against `/api/device/*`. |
| Desktop dashboard | `src/cyberlens/desktop_app.py` | Tkinter window. Scan and chat run in daemon threads and return through `root.after`. State lives in `DashboardSession` (`src/cyberlens/dashboard.py`). |

The two device dashboards duplicate rendering logic. The desktop one does not show report warnings, and the browser one does not clear chat history after a rescan.

## 5. Backend architecture

`create_app()` in `webapp.py` builds a Flask app with a 5 MB request limit and registers:

- `create_api_blueprint()` under `/api` (`api.py`)
- `create_device_blueprint({})` for `/app` and `/api/device/*` (`device_api.py`)

All work is synchronous inside the request. The device blueprint keeps one shared in-memory report for the whole process. `serve()` runs the Werkzeug development server.

```mermaid
sequenceDiagram
    participant C as Client
    participant A as api.py
    participant P as pipeline.py
    participant S as RunStore
    C->>A: POST /api/analyze (JSON)
    A->>A: validate ner_backend and ranker
    A->>P: analyze_text
    P-->>A: AnalysisResult
    alt save is true and text is non-empty
        A->>S: save_run(raw_text, result)
        S-->>A: run_id, created_at
    end
    A-->>C: AnalysisResult JSON plus run metadata
```

## 6. Data and storage architecture

| Store | Location | Access |
| --- | --- | --- |
| Knowledge base | `data/products.json`, `data/cve_store.json`, `data/kb_meta.json` | `KnowledgeBase` loads into memory |
| Labeled corpora | `data/datasets/`, `data/datasets/real/` | T1 seeding, training, evaluation |
| Models | `data/models/t2_crf.pkl`, `data/models/t5_ltr.pkl` (gitignored) | `pickle` |
| Sigma rules | `data/sigma/*.yml` | `sigma_engine.load_rules` |
| Device solutions | `data/device_solutions.json` | `load_solution_kb` |
| Run history | `data/cyberlens_runs.db` by default | `RunStore`, one table `analysis_runs` |
| Device state | `byok.json`, `last_health_report.json` in the config directory | `utility/byok.py` |

There are no migrations. `RunStore.__init__` runs `CREATE TABLE IF NOT EXISTS`. Only web and API analyses are stored; CLI analyses are not.

The default data directory is computed relative to the installed module (`parents[2] / "data"`, or `parents[3]` inside `utility/`). This works for an editable install or a source checkout only.

## 7. Authentication and authorization

CyberLens has **no authentication, sessions, users, or authorization**. The only access boundary is the default bind address `127.0.0.1`. Setting `PORT` changes the default bind for `cyberlens serve` to `0.0.0.0`. Every `/api/` response carries `Access-Control-Allow-Origin: *` unless `CYBERLENS_CORS_ORIGIN` is set. The `Authorization` header is allowed by CORS but never read.

The only credential flow is outbound, for the AI assistant:

```mermaid
flowchart LR
    ENV["CYBERLENS_AI_* env vars"] --> LOAD["load_settings"]
    FILE[("byok.json, mode 0600")] --> LOAD
    UI["Settings form"] --> SAVE["save_settings"]
    SAVE --> FILE
    LOAD --> PUB["public_dict: masked key"]
    LOAD --> REQ["Request with Bearer or x-api-key header"]
    REQ --> PROV["Configured base_url"]
```

## 8. External services

| Service | Caller | When |
| --- | --- | --- |
| NVD CVE API 2.0 | `scripts/sync_nvd_cves.py` | Manual |
| Zenodo records 19483937 and 5789064 | `run_ait.sh`, `ait/wardbeck-v20/extract_v20.py` | Manual |
| Red Hat Bugzilla, Launchpad, Ask Ubuntu, Stack Exchange API, Microsoft Learn, GitHub search, DuckDuckGo HTML | `utility/scrape.py` | `online=True` |
| OpenAI, OpenRouter, Groq, Ollama, Anthropic, custom | `utility/ai_chat.py` | Chat request |
| Local fwupd | `utility/inventory.py` | Every Linux identity collection |

All HTTP uses `urllib.request`. Core `analyze_text` makes no network calls.

## 9. Background work

There are no queues, schedulers, or daemons. The only concurrency is short-lived threads in the desktop dashboard.

## 10. Evaluation architecture

```mermaid
flowchart LR
    Z1["Zenodo AIT-LDS v2.1"] --> RA["run_ait.sh"] --> EA["eval_ait.py"] --> R1["ait/SCENARIO/results"]
    Z2["Zenodo AIT-LDS v2.0"] --> EX["extract_v20.py"] --> PS["prepare_splits.py"]
    PS --> AM["run_aminer_wardbeck.py"]
    PS --> FC["run_cyberlens_frozen.py"]
    AM --> SW["score_wardbeck.py"]
    FC --> SW
    SW --> R2["ait/compare/scores"]
    R2 --> SC["score_compare.py"]
```

`cyberlens eval` scores T1–T6 only. It calls the stage functions directly and bypasses `analyze_text`, so detectors and correlation are excluded.

## 11. Data lifecycle

1. **Ingest.** Text is read fully into memory.
2. **Transform.** Each line becomes an event and a finding.
3. **Present.** CLI text and HTML mask a few secret patterns. JSON keeps the original text.
4. **Persist.** Web and API runs store raw text and full results in SQLite indefinitely. Device scans overwrite a single report file.
5. **Share.** Optional web lookup sends culprit, model, OS, and version. Chat sends device details, parsed facts, and evidence lines to the AI provider.
6. **Delete.** `DELETE /api/runs/<run_id>` removes one run. Device files must be deleted by hand. There is no retention policy.

## 12. Deployment architecture

No deployment exists in the repository. The supported shape is one local process started from a source checkout. See [DEPLOYMENT.md](DEPLOYMENT.md).
