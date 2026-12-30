# Known Issues and Roadmap

Audited 2026-12-30. **R** means reproduced during the audit. **I** means found by code inspection.

## Status summary

- **Working:** T1–T6 pipeline, optional ML models, detectors, correlation, reporting, REST API, evaluation harness, Linux inspection, and both dashboards at smoke level.
- **Partial:** NVD sync, AIT comparison, Windows inspection, BYOK assistant, UpdateGuard bridge.
- **Broken:** `--ranker ltr` without a model, correlation on mixed timestamps, non-editable installs, tests on a fresh clone.
- **Unimplemented:** authentication, CI, packaging of data, UpdateGuard adapter, and the deferred research items in [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md).

## Security

| ID | Severity | Issue | Where |
| --- | --- | --- | --- |
| SEC-1 | Critical | (R) The unauthenticated device API with wildcard CORS lets any website open in the user's browser read device reports, and change AI settings. A changed provider or `base_url` no longer receives the stored key. | `src/cyberlens/webapp.py`, `src/cyberlens/device_api.py`, `save_settings` |
| SEC-2 | High | (I) No authentication on any route. Stored raw logs can be read or deleted. `PORT` binds `0.0.0.0`. No Host header check against DNS rebinding. | `src/cyberlens/api.py`, `src/cyberlens/webapp.py` |
| SEC-3 | Medium | (I) Keys are stored in plaintext. | `src/cyberlens/utility/byok.py` |
| SEC-4 | Medium | (I) Chat sends device details, evidence, and third-party web titles to the provider. Web titles are an injection path. Redacted command lines of processes still running after an OOM kill are included. Masking is pattern-based. | `src/cyberlens/utility/ai_chat.py` |
| SEC-5 | Medium | (R) HTML masking runs per highlighted segment and can leak. `-p` masks unrelated arguments. CLI attack evidence is unmasked. Only three patterns exist. | `src/cyberlens/redact.py`, `_mark_entities_safe` |
| SEC-6 | Low | (I) Pickled models execute code if tampered with. The runner allowlist checks only the executable name and includes PowerShell. Link schemes from web results are not restricted. | ML modules, `src/cyberlens/utility/runner.py`, `src/cyberlens/device_ui.py` |

## Bugs

| ID | Issue | Where |
| --- | --- | --- |
| BUG-1 | (R) `TypeError` when one source IP has lines with and without timestamps. | `correlate._sorted` |
| BUG-2 | (R) `--ranker ltr` without a model raises `FileNotFoundError` (HTTP 500). Missing CRF silently falls back. | `src/cyberlens/t5_rank_ltr.py`, `src/cyberlens/t2_ner.py` |
| BUG-3 | (R) Non-string options or non-object JSON bodies cause HTTP 500. | `src/cyberlens/api.py`, `src/cyberlens/device_api.py` |
| BUG-6 | (I) Default model names are hardcoded. `gpt-4o-mini` shuts down on 2027-01-14 (replacement `gpt-6-luna`). | `PROVIDERS` |
| BUG-8 | (R) `/api/runs` echoes the unclamped `limit`. | `src/cyberlens/api.py` |
| BUG-9 | (R) `lookback_hours` records the unclamped request value. | `inspect_device` |
| BUG-10 | (R) A wheel install lacks `data/`. | `pyproject.toml` |
| BUG-11 | (I) `app` options are silently ignored in the wrong mode. `--browser` does not open a browser. | `cli._app` |
| BUG-12 | (R) T1 cues `sudo:`, `pam_unix(sudo`, and `couldn't start` never match after normalization. | `src/cyberlens/t1_normalize.py` |
| BUG-13 | (I) The software gazetteer ignores `--data-dir`. | `software_gazetteer` |
| BUG-14 | (I) NVD sync overwrites curated CVEs, ignores `versionEndExcluding` and `versionStartExcluding`, falls back to numbers in descriptions, reads 100 results without paging, and restamps metadata after total failure. | `scripts/sync_nvd_cves.py` |
| BUG-15 | (I) Yearless syslog lines assume 2026, which conflicts with audit timestamps from other years. | `src/cyberlens/log_context.py` |
| BUG-16 | (I) Brute-force summaries say "followed by" for successes at any time. Promoted findings keep `INSUFFICIENT` confidence. | `src/cyberlens/correlate.py` |
| BUG-17 | (I) HTML export of a run re-analyzes it and drops skip flags, so it can differ from the stored JSON. | `export_run_html` |

## Device health issues

| ID | Issue | Where |
| --- | --- | --- |
| DEV-1 | (R) Zero readable logs gives `clean` and exit 0. | `inspect_device` |
| DEV-7 | (R) A missing `data/device_solutions.json` crashes every scan. | `load_solution_kb` |
| DEV-8 | (I) GPU driver names are guessed from vendor. The `dmesg` fallback and text `coredumpctl` fallback ignore the lookback window. | `src/cyberlens/utility/identity.py`, `src/cyberlens/utility/linux.py` |
| DEV-9 | (R) `wevtutil /f:xml` lacks rendered text, so a raw bugcheck event is missed. | `src/cyberlens/utility/windows.py` |
| DEV-13 | (R) Command lines for OOM processes are recovered only if the process is still running in the same boot or dumped core within an hour. Generic names such as `java` otherwise stay unidentified. | `src/cyberlens/utility/oom.py` |
| DEV-14 | (I) Advice uses the host's current filesystem, swap, and distro, even for supplied logs from another machine or an earlier configuration. | `src/cyberlens/utility/advice.py` |
| DEV-15 | (I) The AI's adherence to the evidence rules is requested in the prompt and is not checked. | `src/cyberlens/utility/ai_chat.py` |
| DEV-16 | (I) Summed RSS counts shared pages once per process, so multi-process programs can be overstated. | `rank_memory_users` |

DEV-2 to DEV-6 and DEV-10 to DEV-12 were fixed in utility 0.3.0.

## Evaluation issues

| ID | Issue |
| --- | --- |
| EVAL-1 | Real validation rows duplicate template train/dev text: D1 14/43, D2 0/40, D3 11/28, D4 13/20, D5 12/21. D1 and D4 leakage affects trained models. |
| EVAL-2 | T1 macro-F1 ignores predictions outside the gold label set. T5 evaluation uses gold event types with confidence 1.0. |
| EVAL-3 | All 21 real D5 rows are `faithful: true`, and the automatic check only looks for foreign CVE IDs. |
| EVAL-4 | `reports/EVAL_REPORT.md` is stale. `recall_at_3` is a hit rate. `no_t1` has no effect. |
| EVAL-5 | None of the incident definitions in `score_compare.py` reproduces the paper's 9/3 counts. |
| EVAL-6 | One comparison script hardcodes an absolute path, and AMiner setup and config provenance are undocumented. |
| EVAL-7 | Recall is dominated by scan correlation. On audit lines CyberLens found 10/19 against AMiner's 13/19. Full runs miss `dnsteal`, `exfiltration-service`, and `attacker`. |

## Testing gaps

- (R) Three tests fail on a fresh clone (models and prior evaluation required).
- (I) `test_cli_inspect_log_file_json` overwrites the user's saved report.
- (I) `test_desktop_window_renders_scan_results` passes silently without a display and fails without Tkinter.
- (I) `test_health_and_cors` asserts wildcard CORS and will need updating with SEC-1.
- (I) No tests for live collectors, Windows identity, Anthropic, populated fwupd or DKMS output, or browser JavaScript.

## Performance

- (R) 1,383 lines took about 2.9 s. The whole input is held in memory.
- (I) `parse_log_context` is recomputed many times per event. Each call refits T1 and reloads the KB and rules.
- (R) A live device scan took 13.8 s. Web lookup can take minutes. All HTTP work is synchronous.

## Technical debt

- No CI, lockfile, linter, or license.
- Two parallel dashboards and duplicated ranking and evaluation code.
- Stale comments about `auto` CRF selection in `src/cyberlens/options.py` and `src/cyberlens/t2_ner.py`.
- Dead code listed in [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md).
- Template datasets lack the `source` field required by `data/ANNOTATION_GUIDE.md`.

## Roadmap

This ordering is the auditor's recommendation. The repository has no current roadmap.

```mermaid
flowchart LR
    P0["0 Preserve work"] --> P1["1 Secure local API"]
    P0 --> P2["2 Reproducible tests"]
    P1 --> P3["3 Fix BYOK"]
    P2 --> P4["4 CI"]
    P2 --> P5["5 Pipeline crash fixes"]
    P2 --> P6["6 Device accuracy"]
    P4 --> P7["7 Packaging"]
    P6 --> P8["8 Windows validation"]
    P5 --> P9["9 Evaluation integrity"]
    P1 --> P10["10 Hosting, if wanted"]
    P7 --> P10
```

| Rank | Task | Issues | Depends on |
| --- | --- | --- | --- |
| 1 | Mount the device API only for `app --browser`, default CORS off, check Host and Origin, and drop the stored key when `base_url` changes | SEC-1, SEC-2 | 0 |
| 2 | Make tests self-contained | Testing gaps | 0 |
| 3 | Refresh the OpenAI default model and protect stored keys | BUG-6, SEC-3 | 1 |
| 4 | Add CI and pinned dev dependencies | Debt | 2 |
| 5 | Fix pipeline crashes, input validation, and masking | BUG-1 to BUG-3, SEC-5 | 2 |
| 6 | Fix false `clean` and the missing-data crash; consider a low-memory process sampler | DEV-1, DEV-7, DEV-13 | 2 |
| 7 | Package data files and honor `--data-dir` everywhere | BUG-10, BUG-13 | 4 |
| 8 | Validate on real Windows hosts | DEV-9 | 6 |
| 9 | Deduplicate validation data, correct metrics, publish comparison tooling, refresh the report | EVAL-1 to EVAL-7 | 5 |
| 10 | Authentication, WSGI server, retention | SEC-2 | 1, 7 |

Longer term: larger and independently labeled corpora, a safe NVD importer (BUG-14), broader hardware coverage, a single dashboard implementation, throughput work, and an UpdateGuard adapter once its contract is confirmed.
