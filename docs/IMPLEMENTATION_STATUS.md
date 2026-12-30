# Implementation Status

Audited 2026-12-30 on Fedora 44 with Python 3.14.10, at commit `48f5aac` plus the uncommitted working tree.

## Status legend

| Label | Meaning in this audit |
| --- | --- |
| Implemented and verified | Code exists and was exercised by passing tests or a manual run during the audit. |
| Implemented but not verified | Code appears complete, but the real path was not exercised. |
| Partially implemented | Important parts are missing, broken, or unsafe to rely on. |
| Planned but not implemented | Described in project documents or comments, with no implementation. |
| Deprecated or abandoned | Superseded or unused. |

Issue IDs such as `SEC-1` refer to [KNOWN_ISSUES_AND_ROADMAP.md](KNOWN_ISSUES_AND_ROADMAP.md). Test names without a file are in `tests/test_pipeline.py`.

## Summary

| # | Feature | Status | Git state |
| --- | --- | --- | --- |
| 1 | T1–T6 NLP pipeline and knowledge base | Implemented and verified | Committed |
| 2 | CRF NER and LTR ranking | Implemented and verified | Committed |
| 3 | Attack detection | Implemented and verified | Committed |
| 4 | Multi-event correlation | Implemented and verified | Committed |
| 5 | CLI, JSON, and HTML reporting | Implemented and verified | Committed |
| 6 | REST API, analyst UI, run store | Implemented and verified | Committed |
| 7 | NLP evaluation harness and datasets | Implemented and verified | Committed |
| 8 | NVD synchronization | Partially implemented | Committed |
| 9 | AIT-LDS evaluation and AMiner comparison | Partially implemented | Committed |
| 10 | Linux device inspection | Implemented and verified | Committed |
| 11 | Windows device inspection | Partially implemented | Committed |
| 12 | Online solution lookup | Implemented but not verified | Committed |
| 13 | Device dashboards | Implemented and verified (smoke level) | Committed |
| 14 | BYOK AI assistant | Partially implemented | Committed |
| 15 | UpdateGuard bridge | Partially implemented | Committed |

Unless stated otherwise, a feature has no database interaction and no dedicated API endpoint.

## 1. T1–T6 NLP pipeline and knowledge base

- **Status:** Implemented and verified.
- **Purpose:** Turn each log line into a normalized event and an evidence-backed CVE finding.
- **How it works:** See [ARCHITECTURE.md](ARCHITECTURE.md) section 2. `evidence_allows_cve` requires a compatible version or a hardcoded per-CVE behaviour cue. A product name alone yields no CVE.
- **Files:** `src/cyberlens/pipeline.py`, `t1_normalize.py`, `t2_ner.py`, `t3_slots.py`, `t4_link.py`, `t5_rank.py`, `t6_explain.py`, `kb.py`, `schema.py`, `options.py`, `patterns.py`, `preprocess.py` (all in `src/cyberlens/`), plus `data/products.json`, `data/cve_store.json`, `data/kb_meta.json`.
- **Symbols:** `analyze_text`, `normalize_event`, `TfidfClassifier`, `extract_entities`, `extract_product_version_slots`, `link_products`, `rank_cves`, `BM25`, `confidence_for`, `finding_status`, `attach_explanation`, `KnowledgeBase`.
- **Data flow:** text → `NormalizedEvent` → `Finding` → `AnalysisResult`.
- **Dependencies:** Standard library only.
- **Endpoints:** `/api/analyze`, `/api/analyze/file`, `/api/kb/*`.
- **Errors:** A missing or unreadable KB becomes the warning `Vulnerability intelligence unavailable`. Per-line gaps become warnings. A KB record with unexpected fields raises `TypeError`.
- **Security:** `kb.known_cve` filters every candidate. `confirmed` means strong version evidence, and the explanation states that a potential CVE is not confirmation.
- **Tests:** `test_no_cve_hallucination`, `test_apache_path_to_known_cve`, `test_kb_unavailable_warning`, `test_sshd_without_version_emits_no_cve`, `test_failed_login_does_not_imply_openssh_enum_cve`, and others.
- **Limitations:** 22 products and 26 CVEs. Behaviour cues are hardcoded in `t5_rank.py`, so new CVEs are reachable only by version. Three T1 cues can never match (BUG-12). The gazetteer ignores `--data-dir` (BUG-13).

## 2. CRF NER and LTR ranking

- **Status:** Implemented and verified.
- **Purpose:** Optional learned alternatives for T2 and T5.
- **How it works:** `train_crf` fits an L-BFGS CRF on D2 train/dev rows (215 sentences) with regex silver labels. `train_ltr` fits scaled logistic regression on nine features from D4 train/dev rows (62 samples, 53 positive).
- **Files:** `src/cyberlens/t2_ner_crf.py`, `src/cyberlens/t5_rank_ltr.py`.
- **Symbols:** `train_crf`, `extract_entities_crf`, `train_ltr`, `score_features`, `model_available`.
- **Data flow:** `cyberlens train t2|t5` → `data/models/*.pkl` → loaded at inference.
- **Dependencies:** `ml` extra.
- **Errors:** Missing dependencies at training raise `RuntimeError`. Missing CRF model silently falls back to regex. `--ranker ltr` without a model raises `FileNotFoundError` (BUG-2).
- **Security:** Models load through `pickle`, so only trusted files belong in `data/models/`.
- **Tests:** `test_t5_ltr_and_bm25_rankers`, `test_t2_version_provenance_and_crf_spans`. Both need pre-trained models.
- **Limitations:** CRF span F1 is 0.839 against 0.894 for regex. LTR ties BM25 on 20 rows. The default ranker depends on whether a local pickle exists.

## 3. Attack detection

- **Status:** Implemented and verified.
- **Purpose:** Flag malicious patterns in single lines or joined audit records.
- **How it works:** Web regexes over decoded fields; host and audit context rules; DNS label length and entropy; per-host frequency baseline; a Sigma subset engine. Details are in [TECHNICAL_REFERENCE.md](TECHNICAL_REFERENCE.md).
- **Files:** `attack_detect.py`, `host_detect.py`, `dns_detect.py`, `baseline.py`, `sigma_engine.py`, `audit_parse.py`, `http_parse.py`, `log_context.py`, `identity.py` in `src/cyberlens/`; `data/sigma/`.
- **Symbols:** `detect_attacks`, `detect_host`, `detect_dns_line`, `fit_baseline`, `score_event`, `detect_sigma`, `join_audit_lines`, `parse_log_context`.
- **Data flow:** line → `AttackHit` list → `event.attacks` and `finding.attacks`.
- **Errors:** Unparseable lines yield no hits. Sigma condition errors count as no match. An invalid `--baseline-until` raises `ValueError`.
- **Security:** Regex rules can be evaded. Rules were developed alongside the sample logs used in tests.
- **Tests:** `test_url_decoded_attacks_alert_without_cve`, `test_auditd_join_hex_decode_and_command_rules`, `test_host_behaviour_rules`, `test_dns_tunnel_statistics`, `test_sigma_web_rules_cover_ssti_ssrf_and_webshell`, `test_baseline_until_excludes_post_cutoff_logins_from_fit`.
- **Limitations:** DNS parsing covers dnsmasq-style IPv4 lines only. The baseline needs 8 logins per host and is not persisted. Syslog timestamps without a year assume 2026. Without correlation, Wardbeck line recall is 0.002.

## 4. Multi-event correlation

- **Status:** Implemented and verified.
- **Purpose:** Detect brute force, port scans, enumeration, lateral movement, and DNS bursts.
- **How it works:** Events are grouped by source IP and cut into fixed windows that start at the first matching event.
- **Files:** `src/cyberlens/correlate.py`, `src/cyberlens/dns_detect.py`.
- **Symbols:** `correlate`, `_brute_force`, `_long_brute_force`, `_port_scan`, `_id_enumeration`, `_path_enumeration`, `_lateral_movement`, `correlate_dns`.
- **Data flow:** events and findings → `CorrelationAlert` list; flagged `insufficient` findings become `alert`.
- **Errors:** Mixed timestamped and untimestamped lines from one IP raise `TypeError` (BUG-1).
- **Tests:** `test_dummy_correlation_and_masked_report`, `test_slow_brute_force_and_lateral_movement`, `test_behavioural_scan_flags_404_burst_without_scanner_ua`.
- **Limitations:** The HTTP scan rule flags every request in the window. Promoted findings keep `INSUFFICIENT` confidence. The brute-force summary counts successes regardless of order. Lateral movement depends on file order.

## 5. CLI, JSON, and HTML reporting

- **Status:** Implemented and verified.
- **Purpose:** Present results to analysts and tools.
- **How it works:** Benign lines are hidden by default, similar lines are grouped, and a few credential patterns are masked in text and HTML.
- **Files:** `src/cyberlens/cli.py`, `src/cyberlens/report.py`, `src/cyberlens/redact.py`.
- **Symbols:** `main`, `render_html`, `render_html_fragment`, `write_html`, `grouped_events`, `report_summary`, `mask_secrets`.
- **Endpoints:** `/api/runs/<run_id>/export.json`, `/api/runs/<run_id>/report.html`.
- **Errors:** Missing input files produce a traceback.
- **Security:** HTML is escaped. JSON is unmasked by design. Masking has gaps (SEC-5).
- **Tests:** `test_html_report_contains_marks`, `test_cli_analyze_flags`, `test_bearer_mask_and_routine_sudo_hidden`.
- **Limitations:** CLI output prints attack evidence unmasked. The HTML export of a stored run re-analyzes the input.

## 6. REST API, analyst UI, and run store

- **Status:** Implemented and verified.
- **Purpose:** Expose analysis, history, KB browsing, and evaluation over HTTP.
- **Files:** `src/cyberlens/webapp.py`, `src/cyberlens/api.py`, `src/cyberlens/storage.py`.
- **Symbols:** `create_app`, `serve`, `create_api_blueprint`, `RunStore`.
- **Data flow:** request → `analyze_text` → optional `RunStore.save_run` → JSON or HTML.
- **Dependencies:** Flask.
- **Endpoints:** All `/api/*` routes and `/`. See [TECHNICAL_REFERENCE.md](TECHNICAL_REFERENCE.md).
- **Database:** SQLite table `analysis_runs`.
- **Errors:** JSON `{"error", "status"}` for handled 400, 404, 413, and 503. Wrong value types can return 500 (BUG-3).
- **Security:** No authentication, wildcard CORS, raw logs retained indefinitely (SEC-1, SEC-2).
- **Tests:** `tests/test_backend.py` (8 tests), `test_webapp_routes`.
- **Limitations:** The UI cannot browse history or the KB. `baseline_until` is not exposed. The 5 MB cap applies to request bodies.

## 7. NLP evaluation harness and datasets

- **Status:** Implemented and verified (the harness runs; see limitations on what the numbers mean).
- **Purpose:** Measure T1–T6 and run ablations.
- **Files:** `src/cyberlens/eval.py`, `scripts/generate_datasets.py`, `scripts/build_real_validation.py`, `data/datasets/`, `data/ANNOTATION_GUIDE.md`.
- **Symbols:** `run_eval`, `validate_real`.
- **Data flow:** JSONL corpora → stage functions → `reports/eval_latest.json`, `reports/error_taxonomy.json`.
- **Endpoints:** `GET /api/eval`, `POST /api/eval/run`.
- **Errors:** Missing KB raises `KnowledgeBaseError` (503 over the API).
- **Tests:** `test_eval_reports_all_tasks`, `test_eval_ablation_smoke`, `test_real_validation_files_exist`, `test_eval_endpoints`.
- **Limitations:** Validation rows overlap training rows, T5 is scored with gold event types, and all D5 rows are labeled faithful (EVAL-1 to EVAL-4).

## 8. NVD synchronization

- **Status:** Partially implemented.
- **Purpose:** Extend the local CVE store for the closed product set.
- **Files and symbols:** `scripts/sync_nvd_cves.py`: `sync`, `_fetch_cpe`, `_map_cve`.
- **Data flow:** NVD CVE API 2.0 → mapped records → overwrite `data/cve_store.json` and `data/kb_meta.json`.
- **Errors:** Network errors are collected and the script exits 1 after writing.
- **Security:** The API key is accepted only as a command-line argument.
- **Tests:** `test_nvd_sync_mapper` covers mapping only. No live sync was run.
- **Limitations:** Overwrites curated records, ignores exclusive version bounds, reads only the first 100 results, and restamps metadata even when every fetch fails (BUG-14).

## 9. AIT-LDS evaluation and AMiner comparison

- **Status:** Partially implemented. Scores exist and are reproducible from stored outputs, but they are provisional and the comparison tooling is incomplete outside this machine.
- **Purpose:** Benchmark detection against AIT-LDS labels and AMiner.
- **Files:** `run_ait.sh`, `eval_ait.py`, `ait/wardbeck-v20/extract_v20.py`, `ait/compare/prepare_splits.py`, `ait/compare/run_aminer_wardbeck.py`, `ait/compare/run_cyberlens_frozen.py`, `ait/compare/score_wardbeck.py`, `score_compare.py`. `extract_v20.py` is kept locally only.
- **Symbols:** `run_eval`, `derive_label_periods`, `score_access_with_error` in `eval_ait.py`.
- **Dependencies:** `wget`, `unzip`, `md5sum`, network access to Zenodo; for comparison, AMiner, its configs, and PyYAML.
- **Errors:** Non-zero exit with a message.
- **Tests:** `python eval_ait.py --self-test` passed. Rescoring the stored flagged lines with `score_compare.py` reproduced the published numbers. Full runs were not repeated.
- **Limitations:** Only Apache and audit logs are scored. `dnsteal`, `exfiltration-service`, and `attacker` periods are missed in both full runs. None of the four incident definitions matches the paper's 9 access and 3 audit incidents (EVAL-5 to EVAL-7).

## 10. Linux device inspection

- **Status:** Implemented and verified on one Fedora host with an NVIDIA GPU.
- **Purpose:** Find crashes and discrepancies and explain them.
- **How it works:** Collect identity, inventory, filesystem, and swap; read kernel logs across all boots in the window plus coredumps; parse whole OOM blocks and detect 16 incident kinds; label each cause confirmed, likely, or unknown with its supporting line; link incidents only through a shared PID, unit, or device; generate system-specific checks before changes; and choose a primary problem.
- **Files:** `src/cyberlens/utility/` (`inspect.py`, `identity.py`, `inventory.py`, `linux.py`, `detect.py`, `oom.py`, `diagnose.py`, `advice.py`, `system_profile.py`, `runner.py`, `schema.py`, `report.py`), `data/device_solutions.json`.
- **Symbols:** `inspect_device`, `inspect_logs`, `collect_identity`, `collect_linux_logs`, `detect_incidents`, `parse_oom_events`, `assess`, `build_advice`, `diagnose_incidents`, `identify_primary_problem`, `LiveRunner`.
- **Endpoints:** `POST /api/device/inspect`, `GET /api/device/report`.
- **Errors:** Collection failures become warnings. A missing solutions file raises `FileNotFoundError`.
- **Security:** Subprocesses are limited by executable name. Evidence in reports is unmasked.
- **Tests:** `tests/test_device_utility.py`, `tests/test_oom_diagnosis.py`. A live 48-hour scan took about 4 s and read about 16,000 records.
- **Limitations:** Only GPUs are inventoried. Zero readable logs reports `clean`. See DEV-1, DEV-7, DEV-8, and DEV-13 to DEV-16.

## 11. Windows device inspection

- **Status:** Partially implemented.
- **Purpose:** Same diagnosis on Windows.
- **Files and symbols:** `src/cyberlens/utility/windows.py` (`collect_windows_logs`, `parse_windows_events_xml`), `_windows_identity` in `src/cyberlens/utility/identity.py`.
- **Data flow:** PowerShell CIM query and `wevtutil qe` → shared detector.
- **Errors:** Failures become warnings; malformed XML events are skipped.
- **Tests:** `test_windows_event_xml_detects_bugcheck_and_app_crash` in `tests/test_device_utility.py`, using a fixture. Not run on Windows.
- **Limitations:** `/f:xml` omits rendered messages, so rules that expect message text miss real events (DEV-9). No package or firmware inventory. Windows filesystem and pagefile detection is untested on a real host.

## 12. Online solution lookup

- **Status:** Implemented but not verified.
- **Purpose:** Add links to public reports about an incident.
- **Files and symbols:** `src/cyberlens/utility/scrape.py`: `scrape_solutions`, `default_fetch`, and per-source parsers.
- **Data flow:** up to 5 incidents × up to 3 queries × several sources → filtered links in `web_sources` and `solutions`.
- **Errors:** Fetch failures become warnings.
- **Security:** Sends culprit, model, OS, and version to third parties. Fetched titles can later reach the AI prompt.
- **Tests:** `test_online_scrape_uses_device_query_and_adds_web_solutions` with a fake fetcher. Live sources were not queried.
- **Limitations:** OOM kills are skipped. Sequential with a 0.8 s pause per successful request. Ask Ubuntu and Microsoft Learn use a generic link parser.

## 13. Device dashboards

- **Status:** Implemented and verified at smoke level.
- **Purpose:** Scan, search and filter incidents, read a plain-language overview with copyable steps, inspect technical details, configure AI, and chat.
- **Files and symbols:** `src/cyberlens/desktop_app.py` (`DesktopDashboard`, `launch_desktop`), `src/cyberlens/dashboard.py` (`DashboardSession`), `src/cyberlens/dashboard_view.py` (`report_view`), `src/cyberlens/device_ui.py` (`APP_PAGE`), `src/cyberlens/device_api.py` (`create_device_blueprint`).
- **Dependencies:** Tkinter for desktop, Flask for browser.
- **Endpoints:** `/app` and `/api/device/*`.
- **Errors:** Shown inline. Scan exceptions return 500 over the API.
- **Security:** The browser UI escapes text. See SEC-1 for API exposure.
- **Tests:** `tests/test_desktop_dashboard.py`, `tests/test_device_app.py`. The Tk tests cover rendering, filtering, and settings, and are skipped without a display. The browser JavaScript has no automated test.
- **Limitations:** Duplicated UI logic, though both dashboards share content from `dashboard_view.py`. Tk screen-reader support is limited.

## 14. BYOK AI assistant

- **Status:** Partially implemented.
- **Purpose:** Answer questions about the latest report with a user-supplied model.
- **Files and symbols:** `src/cyberlens/utility/byok.py` (`load_settings`, `save_settings`, `ByokSettings`), `src/cyberlens/utility/ai_chat.py` (`chat_about_report`, `build_report_context`).
- **Data flow:** settings + parsed facts, assessment, missing evidence, and system profile + history → provider → reply text.
- **Endpoints:** `/api/device/ai/settings`, `/api/device/chat`.
- **Errors:** `AiChatError` maps to HTTP 400 or CLI exit 2.
- **Security:** Plaintext key in a 0600 file. The stored key is bound to its provider and base URL.
- **Tests:** `tests/test_device_app.py` with a fake opener. No live provider was called.
- **Limitations:** The OpenAI default model is scheduled for retirement (BUG-6).

## 15. UpdateGuard bridge

- **Status:** Partially implemented.
- **Purpose:** Export device data in a shape a separate project named UpdateGuard can consume.
- **Files and symbols:** `src/cyberlens/utility/bridge.py`: `to_updateguard_payload`.
- **Data flow:** `HealthReport` → `cyberlens.updateguard.bridge.v2` JSON via `cyberlens inspect --updateguard`.
- **Tests:** `test_updateguard_payload_keeps_matching_data_timestamps_and_review_hints`.
- **Limitations:** No consumer or adapter is in this repository, and compatibility is unknown. `holds` is always empty. Warnings always have `low` confidence. 

## Planned but not implemented

| Item | Evidence |
| --- | --- |
| Background sampler that records top processes and redacted command lines when memory is low | Proposed after an OOM investigation; see DEV-13. `detect_incidents(process_lookup=...)` can consume its output. |
| UpdateGuard adapter | Comments in `src/cyberlens/utility/__init__.py` and `bridge.py` |
| ATT&CK enrichment | `system_specification.md` section 13, optional post-MVP |
| Neural or transformer NLP models, open-world CPE, evidence graphs | `Development_workflow.md` phases 4 and section 8, deferred |
| Per-entity F1, ambiguity rate, evidence coverage, latency and memory metrics | `system_specification.md` section 17 |
| Explicit reporting of missing model artifacts | `System_rules.md` OFF4 |

## Deprecated or abandoned

| Item | Notes |
| --- | --- |
| User-agent and sensitive-path scan detection | Replaced in `66bdfbc`. The patterns remain for report grouping. |
| Behaviour cues for CVE-2018-15473 | Removed in `6722484`. |
| Fixed russellmitchell AIT runner | Replaced in `66bdfbc`. Local leftovers `ait/data/`, `ait/results/`, `ait/run.log`, `ait/commit.txt`. `eval_ait.py` defaults still point there. |
| `Processed_datasets/`, `Processed_datasets.zip`, `Description_stats_datasets/` | Local, gitignored IDS feature data, marked unused. |
| `ait/compare/configs/expert1.yml`, `ait/compare/configs/expert2.yml`, `ait/compare/configs/expert3.yml` | Local configs that no script reads. |
| Dead code | `PipelineOptions.t2_version_label`, `preprocess.tokenize`, `correlate._in_window`, `DeviceIdentity.search_terms`, `RPM_PACKAGES`, allowlisted `modinfo`, bridge kind `nvme_timeout`. |
| `joblib` dependency | Declared in the `ml` extra and never imported. |

## Duplicated and disconnected code

- Candidate pooling is duplicated in `t5_rank.rank_cves` and `t5_rank_ltr._pairs_for_event`.
- T1 seeding is duplicated in `pipeline._seed_t1` and `eval._seed_t1_from_template`.
- Version pairing differs between T3 evaluation (24 characters) and T4 (28 characters).
- Report assembly is duplicated in `inspect_device` and `inspect_logs`.
- `inspect_device(data_dir=...)` is never passed by the CLI, API, or dashboard.
- `data/samples/linux_enterprise_logs.txt` and `data/samples/test.txt` are not used by tests.
