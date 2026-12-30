# Technical Reference

## 1. Technology stack

| Layer | Technology |
| --- | --- |
| Language | Python `>=3.10` (audited on 3.14.10; older versions not tested) |
| Packaging | setuptools `>=68`, src layout, console script `cyberlens` |
| Web | Flask development server, inline HTML and vanilla JavaScript |
| Desktop | Tkinter |
| Storage | SQLite, JSON, JSONL, pickle |
| HTTP client | `urllib.request` |

### Dependencies (`pyproject.toml`)

| Extra | Requirement | Audited version |
| --- | --- | --- |
| core | none | |
| `dev` | `pytest>=7.0` | 9.1.1 |
| `ml` | `sklearn-crfsuite>=0.3.6` | 0.5.0 |
| `ml` | `scikit-learn>=1.3` | 1.9.0 |
| `ml` | `joblib>=1.3` | not imported directly |
| `web` | `flask>=3.0` | 3.1.3 |

There is no lockfile. `ait/compare/run_aminer_wardbeck.py` imports PyYAML, which is not declared.

## 2. Command-line interface

`cyberlens` and `python -m cyberlens.cli` both call `cyberlens.cli.main`.

| Command | Arguments and options | Exit codes |
| --- | --- | --- |
| `analyze` | `[path]` (stdin if omitted), `--json`, `--html FILE`, `--ner-backend auto\|regex\|crf`, `--ranker auto\|bm25\|ltr`, `--show-benign`, `--verbose`, `--data-dir`, `--baseline-until` | 0 |
| `eval` | `--ablation`, `--data-dir` | 0 |
| `train` | `t2\|t5`, `--data-dir`, `--no-silver` | 0 |
| `serve` | `--host`, `--port`, `--data-dir`, `--db-path` | |
| `inspect` | `--json`, `--updateguard`, `--online`, `--offline`, `--hours` (48), `--log-file`, `--windows-xml`, `--platform linux\|windows`, `--out` | 0 clean, 1 otherwise |
| `app` | `--browser`, `--host`, `--port` (8090), `--no-scan`, `--data-dir`, `--db-path` | 0 |
| `chat` | `message...`, `--incident`, `--scan`, `--online`, `--hours` | 0, 2 on `AiChatError` |

Notes:

- `--baseline-until` accepts `YYYY-MM-DD`, `YYYY-MM-DD HH:MM`, or `YYYY-MM-DD HH:MM:SS`.
- In `inspect`, `--offline` overrides `--online` and `--updateguard` overrides `--json`.
- In `app`, `--no-scan` applies only to desktop mode. The other options apply only to `--browser`. Browser mode prints the URL and does not open a browser.
- `chat` scans automatically when no saved report exists.

## 3. Configuration

| Variable | Default | Purpose | Read in |
| --- | --- | --- | --- |
| `CYBERLENS_DB` | `<data-dir>/cyberlens_runs.db` | SQLite path; `--db-path` wins | `webapp.py` |
| `CYBERLENS_CORS_ORIGIN` | `*` | `Access-Control-Allow-Origin` for `/api/` | `webapp.py` |
| `PORT` | unset (8080) | Port for `serve`; when set and no `--host`, binds `0.0.0.0` | `webapp.py` |
| `CYBERLENS_CONFIG_DIR` | unset | Overrides the device config directory | `utility/byok.py` |
| `XDG_CONFIG_HOME` | `~/.config` | Parent of `cyberlens/` on Unix | `utility/byok.py` |
| `APPDATA` | `~/AppData/Roaming` | Parent of `cyberlens/` on Windows | `utility/byok.py` |
| `CYBERLENS_AI_PROVIDER` | `openai` | Provider key | `utility/byok.py` |
| `CYBERLENS_AI_BASE_URL` | provider default | API base URL | `utility/byok.py` |
| `CYBERLENS_AI_MODEL` | provider default | Model name | `utility/byok.py` |
| `CYBERLENS_AI_API_KEY` | empty | Secret API key | `utility/byok.py` |

AI environment variables override `byok.json`. If the config directory is not writable, `./.cyberlens/` is used. There is no `.env` loader.

### AI providers (`PROVIDERS` in `src/cyberlens/utility/byok.py`)

| Key | Base URL | Default model |
| --- | --- | --- |
| `openai` | `https://api.openai.com/v1` | `gpt-4o-mini` |
| `openrouter` | `https://openrouter.ai/api/v1` | `openai/gpt-4o-mini` |
| `groq` | `https://api.groq.com/openai/v1` | `openai/gpt-oss-20b` |
| `ollama` | `http://127.0.0.1:11434/v1` | `llama3.1` (no key needed) |
| `anthropic` | `https://api.anthropic.com` | `claude-haiku-5-5` |
| `custom` | empty | empty |

Unknown providers become `custom`. Requests go to `<base_url>/chat/completions`, or `<base_url>/v1/messages` for Anthropic, with a 45 s timeout and a `CyberLens/0.2` User-Agent. Blank values, and defaults belonging to another provider, are replaced by the selected provider's defaults. A key with a recognizable prefix of another provider is refused. An environment key is used only with `CYBERLENS_AI_BASE_URL` or the provider default URL.

## 4. HTTP API

Errors are `{"error": "...", "status": <code>}`. Request bodies are capped at 5 MB. No route requires authentication.

### Analysis API (`src/cyberlens/api.py`, `src/cyberlens/webapp.py`)

| Method and path | Input | Output |
| --- | --- | --- |
| `GET /` | | Analyst HTML form |
| `POST /` | form `log`, `ner_backend`, `ranker` | HTML with results; saves a run |
| `GET /api/health` | | `status` (`ok` or `degraded`), `offline`, `kb`, `models`, `runs_stored`. Always HTTP 200. |
| `GET /api/samples` | | `{"samples": [{id, label, text}]}` |
| `GET\|POST /api/analyze` | see below | `AnalysisResult`, plus `run_id`, `created_at`, `source_name` when saved |
| `POST /api/analyze/file` | multipart `file`, `ner_backend`, `ranker`, `save` (true), skip flags | Same as above; `source_name` is the filename |
| `GET /api/runs` | `limit` (50, clamped 1–200), `offset` | `{total, limit, offset, runs}` |
| `GET /api/runs/<run_id>` | | Row with `raw_text` and `result` |
| `DELETE /api/runs/<run_id>` | | `{deleted, run_id}` |
| `GET /api/runs/<run_id>/export.json` | | Stored result as attachment |
| `GET /api/runs/<run_id>/report.html` | | HTML from re-running analysis |
| `GET /api/kb/meta` | | Version, counts, raw `meta`; 503 without KB |
| `GET /api/kb/products` | `q` | `{kb_version, count, products}` |
| `GET /api/kb/cves` | `product_id`, `severity`, `q` | `{kb_version, count, cves}` |
| `GET /api/kb/cves/<cve_id>` | | `{kb_version, cve}` |
| `GET /api/eval` | | Contents of `reports/eval_latest.json`; 404 if absent |
| `POST /api/eval/run` | `ablation` (default true) | Fresh evaluation report |

`/api/analyze` input modes:

- **JSON:** `text`, `source_name`, `ner_backend`, `ranker`, `save` (default true), `skip_t1`, `skip_linking`, `skip_version_gate`.
- **Otherwise:** raw body or query `q`, with `source_name`, `ner_backend`, `ranker`, `save` (default false) in the query string. Skip flags are ignored in this mode.

### Device API (`src/cyberlens/device_api.py`)

| Method and path | Input | Output |
| --- | --- | --- |
| `GET /app` | | Dashboard HTML |
| `GET /api/device/report` | | Latest `HealthReport`; 404 if none |
| `POST /api/device/inspect` | `hours` (48), `online`, `log_text`, `windows_xml`, `platform` | `HealthReport`; 500 on scan failure |
| `GET /api/device/ai/settings` | | `provider`, `base_url`, `model`, `api_key_set`, `api_key_masked`, `ready`, `providers`, `provider_defaults` |
| `POST /api/device/ai/settings` | `provider`, `base_url`, `model`, `api_key`, `clear_key` | Same as GET. An empty key keeps the stored one only if provider and `base_url` are unchanged. |
| `POST /api/device/chat` | `message`, `history`, `incident_id` | `{"reply"}`; 409 without a report; 400 on `AiChatError` |

## 5. Storage schemas

### SQLite `analysis_runs` (`src/cyberlens/storage.py`)

| Column | Type | Meaning |
| --- | --- | --- |
| `run_id` | TEXT PK | 12 hex characters |
| `created_at` | TEXT | UTC ISO timestamp, indexed descending |
| `source_name` | TEXT | Caller label, filename, or `web-form` |
| `input_sha256`, `kb_version`, `ner_backend`, `ranker` | TEXT | Run metadata |
| `event_count`, `finding_count` | INTEGER | Both equal the number of events |
| `cve_count` | INTEGER | Distinct candidate CVEs |
| `warning_count` | INTEGER | Number of warnings |
| `raw_text` | TEXT | Unmodified input |
| `result_json` | TEXT | Serialized `AnalysisResult` |

`RunStore` methods: `save_run`, `list_runs`, `get_run`, `delete_run`, `count`.

### Knowledge base

- `data/products.json`: list of `{product_id, vendor, name, cpe, aliases}`.
- `data/cve_store.json`: list of `{cve_id, product_id, description, affected_versions, version_min, version_max, severity, cwe, cvss}`.
- `data/kb_meta.json`: `version` (`2026-08-18-closed-set-v2`), `source`, `product_count`, `note`.

Fields map directly onto dataclasses, so extra or missing keys fail.

### Datasets

| File | Template rows | Real rows | Fields besides `text`, `split` |
| --- | --- | --- | --- |
| `d1_normalization.jsonl` | 224 | 43 | `event_type` |
| `d2_ner.jsonl` | 250 | 40 | `entities[{type,text,start,end}]`, `product_version` |
| `d3_linking.jsonl` | 103 | 28 | `product_id`, `version` |
| `d4_ranking.jsonl` | 60 | 20 | `event_type`, `relevant_cves` |
| `d5_faithfulness.jsonl` | 40 | 21 | `event_type`, `relevant_cves`; real adds `faithful`, `unsupported` |

Real rows add `source: "real"` and `split: "validation"`. Template splits come from a SHA-256 of the text (about 70/15/15).

### Device files

- `data/device_solutions.json`: `{version, kinds: {<kind>: {cause, why, solutions[], missing[]}}}`. `cause` is the fallback for unknown causes. Kinds with a builder in `utility/advice.py` have no `solutions`; other steps are `{kind, text, command, warning}`..
- `byok.json`: `{provider, base_url, model, api_key}`.
- `last_health_report.json`: one serialized `HealthReport`.

## 6. Domain models

### `src/cyberlens/schema.py`

| Type | Fields or values |
| --- | --- |
| `EventType` | `AUTHENTICATION_FAILURE`, `AUTHENTICATION_SUCCESS`, `PRIVILEGE_ESCALATION`, `PROCESS_CREATION`, `NETWORK_CONNECTION`, `SERVICE_ERROR`, `SOFTWARE_BANNER`, `UNRESOLVED` |
| `IdentityStatus` | `Observed`, `Inferred`, `Unresolved` |
| `LinkStatus` | `linked`, `ambiguous`, `unresolved` |
| `Confidence` | `HIGH`, `MEDIUM`, `LOW`, `INSUFFICIENT` |
| `FindingStatus` | `confirmed`, `candidate`, `alert`, `insufficient` |
| `Entity` | `type`, `text`, `start`, `end`, `confidence` |
| `ProductLink` | `mention`, `mention_start`, `mention_end`, `product_id`, `cpe`, `score`, `status`, `identity`, `version` |
| `AttackHit` | `kind`, `field`, `evidence`, `decoded`, `pattern`, `confidence` |
| `CorrelationAlert` | `kind`, `source_ip`, `window_start`, `window_end`, `event_ids`, `count`, `summary` |
| `CveCandidate` | `cve_id`, `score`, `reasons`, `severity`, `description`, `version_compatible`, `cwe`, `cvss` |
| `NormalizedEvent` | `event_id`, `raw_text`, `event_type`, `event_type_confidence`, `entities`, `product_links`, `attacks`, `model_versions`, `source_ip`, `timestamp` |
| `Finding` | `finding_id`, `event_id`, `candidate_cves`, `selected_candidate`, `confidence`, `explanation`, `evidence_spans`, `kb_version`, `model_versions`, `status`, `linked_products`, `support_events`, `attacks` |
| `AnalysisResult` | `events`, `findings`, `kb_version`, `model_versions`, `input_sha256`, `warnings`, `correlations` |

`PipelineOptions` (`src/cyberlens/options.py`): `ner_backend`, `ranker`, `skip_t1`, `skip_linking`, `skip_version_gate`, `baseline_until`.

Entity types: `ip`, `port`, `username`, `process`, `software`, `version`, `os`, `file`, `domain`, `timestamp`.

### `src/cyberlens/utility/schema.py`

Schema `cyberlens.device_health.v1`, utility version `0.3.0`.

| Type | Fields |
| --- | --- |
| `HealthReport` | `schema`, `utility_version`, `scanned_at`, `platform`, `online`, `device`, `sources_read`, `warnings`, `records_examined`, `lookback_hours`, `status`, `primary_problem`, `incidents` |
| `Incident` | `incident_id`, `kind`, `severity`, `title`, `cause`, `culprit`, `culprit_component`, `culprit_version`, `why`, `evidence`, `first_seen`, `last_seen`, `count`, `search_query`, `solutions`, `web_sources`, `cause_confidence`, `cause_evidence`, `facts`, `missing`, `related` |
| `Solution` | `text`, `source` (`local`, `search`, `official`, `web`), `url`, `title`, `kind` (`check`, `change`, `info`), `command`, `warning` |
| `LogRecord` | `source`, `message`, `timestamp`, `process`, `priority`, `raw`, `boot_id` |
| `DeviceIdentity` | OS, DMI, BIOS, CPU fields plus `components`, `packages`, `dkms`, `firmware_updates`, `system` |

`primary_problem` has `title`, `kind`, `culprit`, `cause`, `cause_confidence`, `cause_evidence`, `severity`, `incident_ids`, `lead_incident_id`. `incident_ids` holds the lead and only evidence-linked incidents.

`cause_confidence` is `confirmed`, `likely`, or `unknown`. `related` entries are `{incident_id, title, reason, evidence}`. `system` holds `distro_family`, `immutable`, `filesystems`, `root_filesystem`, `swap`, `swap_type`, `zswap`, `zram_config`, `ram_mib`.

For `oom_kill`, each kill is one incident and `culprit` is the victim. `facts` includes `trigger`, `victim`, `victim_pid`, `constraint` (`global_oom`, `cgroup`, `memory_pressure`, or another kernel constraint), `swap_free_kib`, `swap_total_kib`, `top_memory_users` (up to 8 groups ranked by RAM plus swap), and `likely_contributor` (`likely` at 30% or more). `/api/device/*` adds a display-only top-level `view` built by `dashboard_view.report_view`. Severities are `crash`, `warning`, `discrepancy`.

Incident kinds: `kernel_oops`, `kernel_alloc_fail`, `nvidia_driver`, `gpu_reset`, `app_crash`, `app_hang`, `oom_kill`, `disk_io`, `filesystem_error`, `unexpected_reboot`, `windows_bugcheck`, `whea_hardware`, `service_failed`, `driver_mismatch`, `update_failure`, `thermal_trip`.

## 7. Module index

Paths are relative to `src/cyberlens/`.

| Module | Version | Key symbols |
| --- | --- | --- |
| `pipeline.py` | | `analyze_text`, `analyze_file` |
| `t1_normalize.py` | `t1-format-tfidf-v0.2` | `normalize_event`, `format_score`, `rule_score`, `seed_classifier` |
| `t2_ner.py` | `t2-regex-gazetteer-v0.3` | `extract_entities`, `extract_entities_regex`, `software_gazetteer` |
| `t2_ner_crf.py` | `t2-crf-v0.2` | `train_crf`, `extract_entities_crf` |
| `t3_slots.py` | `t3-version-slot-v0.3` | `extract_product_version_slots`, `product_version_pairs` |
| `t4_link.py` | `t4-alias-fuzzy-v0.3` | `link_products` |
| `t5_rank.py` | `t5-bm25-version-v0.4` | `rank_cves`, `evidence_allows_cve`, `behaviour_match` |
| `t5_rank_ltr.py` | `t5-ltr-logistic-v0.1` | `train_ltr`, `score_features` |
| `t6_explain.py` | `t6-template-v0.3` | `confidence_for`, `finding_status`, `explain`, `unsupported_claims` |
| `attack_detect.py` | `attack-rules-v0.2` | `detect_attacks`, `normalize_web_input` |
| `host_detect.py` | `host-context-v0.3` | `detect_host`, `is_routine_sudo` |
| `dns_detect.py` | `dns-stats-v0.1` | `parse_dns`, `detect_dns_line`, `correlate_dns` |
| `baseline.py` | `baseline-nb-v0.1` | `HostBaseline`, `fit_baseline`, `score_event` |
| `sigma_engine.py` | `sigma-subset-v0.1` | `load_rules`, `event_fields`, `match_rule`, `detect_sigma` |
| `correlate.py` | `corr-window-v0.4` | `correlate` |
| `log_context.py` | | `parse_log_context`, `parse_timestamp`, `access_ignore_spans` |
| `http_parse.py` | | `parse_access_log`, `parse_error_log`, `url_decode` |
| `audit_parse.py` | | `parse_audit_line`, `join_audit_lines`, `decode_audit_arg` |
| `identity.py` | | `is_service_account`, `dest_scope`, `parse_scp_target` |
| `kb.py` | | `KnowledgeBase`, `KnowledgeBaseError` |
| `eval.py` | | `run_eval` |
| `report.py` | | `render_html`, `render_html_fragment`, `write_html`, `grouped_events`, `report_summary` |
| `redact.py` | | `mask_secrets` |
| `utility/inspect.py` | | `inspect_device`, `inspect_logs` |
| `utility/identity.py` | | `collect_identity`, `detect_platform` |
| `utility/inventory.py` | | `collect_linux_packages`, `collect_dkms`, `collect_firmware_updates` |
| `utility/linux.py` | | `collect_linux_logs`, `parse_journal_json_lines`, `parse_plain_log`, `parse_coredump_json` |
| `utility/windows.py` | | `collect_windows_logs`, `parse_windows_events_xml` |
| `utility/detect.py` | | `detect_incidents` |
| `utility/oom.py` | | `parse_oom_events`, `rank_memory_users`, `oom_facts`, `live_process_lookup`, `redact_cmdline` |
| `utility/system_profile.py` | | `collect_system_profile`, `windows_profile`, `describe_profile` |
| `utility/advice.py` | | `build_advice` |
| `utility/diagnose.py` | | `assess`, `diagnose_incidents`, `identify_primary_problem`, `load_solution_kb` |
| `utility/scrape.py` | | `scrape_solutions` |
| `utility/runner.py` | | `LiveRunner`, `MapRunner`, `ALLOWED_COMMANDS` |
| `utility/byok.py` | | `load_settings`, `save_settings`, `load_last_report`, `save_last_report` |
| `utility/ai_chat.py` | | `chat_about_report`, `build_report_context`, `AiChatError` |
| `utility/bridge.py` | `cyberlens.updateguard.bridge.v2` | `to_updateguard_payload` |
| `utility/report.py` | | `format_user_report`, `incident_lines`, `fact_rows`, `memory_rows`, `solution_groups` |
| `dashboard.py` | | `DashboardSession` |
| `desktop_app.py` | | `DesktopDashboard`, `launch_desktop` |

## 8. Detection rules

| Detector | Kinds | Thresholds |
| --- | --- | --- |
| Web | `jndi`, `sqli`, `xss`, `traversal`, `command_injection` | Regex on raw and decoded fields |
| Host | `reverse_shell`, `log_tampering`, `persistence`, `uid0_account`, `privilege_escalation`, `service_account_exec`, `exfiltration`, `defense_evasion` | Regex plus identity and destination context |
| DNS | `dns_tunnel` | Label ≥ 24 chars and entropy ≥ 3.7, or TXT/NULL/CNAME ≥ 20 chars, entropy ≥ 3.4, mixed digits |
| Baseline | `unusual_login`, `unusual_account`, `unusual_command` | ≥ 8 logins or account observations, surprise ≥ 3.2 bits; commands ≥ 5 observations and ≥ 3.5 bits |
| Sigma | from each rule's `kind` | Modifiers `contains`, `startswith`, `endswith`, `re`, `all`; conditions `and`, `or`, `not`, `1 of`, `all of` |

| Correlation | Condition |
| --- | --- |
| `brute_force` | ≥ 5 failures in 10 min, or ≥ 10 in 24 h |
| `port_scan` | ≥ 5 distinct dropped destination ports in 10 min |
| `enumeration` (IDs) | ≥ 5 distinct numeric IDs under one path prefix in 10 min |
| `enumeration` (scan) | ≥ 10 responses of 403/404, or ≥ 40 paths with ≥ 8 failures, in 10 min |
| `lateral_movement` | SSH success from a brute-force IP, then the same account on another host |
| `dns_tunnel` | ≥ 8 distinct names under one parent in 5 min with a suspicious label or ≥ 8 TXT/NULL |

## 9. Collection limits

- Lookback is clamped to 1–336 hours inside the collectors.
- Linux: up to 12,000 lines per journal query (kernel, warning and above, previous-boot kernel), `dmesg` fallback, `coredumpctl`.
- Windows: System and Application channels, levels 1–3, up to 2,000 events each.
- Up to 12 evidence lines of 400 characters per incident.

## 10. Scripts

| Command | Effect |
| --- | --- |
| `python scripts/generate_datasets.py` | Rewrites `data/datasets/*.jsonl` |
| `python scripts/generate_datasets.py --validate-real` | Validates real corpora |
| `python scripts/build_real_validation.py --build-real` | Rewrites and validates `data/datasets/real/` |
| `python scripts/sync_nvd_cves.py [--data-dir] [--api-key] [--delay 0.6]` | Rewrites the CVE store |
| `bash run_ait.sh <scenario>` | Downloads AIT-LDS v2.1 and writes `ait/<scenario>/` |
| `python eval_ait.py --data-dir D --out-dir O [--baseline-until] [--dataset-name]` | Scores extracted logs |
| `python eval_ait.py --self-test` | Scorer self-check |
| `python score_compare.py <dataset_root> <scores_dir>` | Writes `<scores_dir>/shared_scores.json` |

## 11. Measured evaluation

From `cyberlens eval --ablation` on 2026-12-30 with trained models.

| Metric | Real validation | Template test |
| --- | --- | --- |
| T1 accuracy / macro-F1 | 0.953 / 0.950 | 1.000 / 1.000 |
| T2 span F1 (regex) | 0.894 | 1.000 |
| T2 span F1 (CRF) | 0.839 | not measured |
| T3 version recall / pair F1 | 1.000 / 0.879 | 1.000 / 1.000 |
| T4 accuracy | 1.000 | 1.000 |
| T5 P@1 / nDCG@3 | 1.000 / 1.000 | 0.889 / 0.959 |
| T6 auto faithful | 1.000 | 1.000 |

Ablation T5 P@1: `no_t1` 1.0, `no_linking` 0.0, `no_version_gate` 0.95, `crf_ner` 0.9. Read these with EVAL-1 to EVAL-4 in [KNOWN_ISSUES_AND_ROADMAP.md](KNOWN_ISSUES_AND_ROADMAP.md).
