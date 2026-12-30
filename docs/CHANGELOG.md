# Changelog

Reconstructed from Git history on `master`. The project has no versioned releases; `pyproject.toml` declares `0.1.0`. Times are UTC+5:30.

## Before Git history

Undated design work known from documents: v1.0 concept, `CyberLens_Development_Grill.docx`, `CyberLens_NLP_Refinement.docx`, v2.0 design documents, and `MVP_CONTRACT.md`. The KB version string carries 2026-08-18 and `Updated task.md` is dated 2026-08-28.

## 2026-08-18: `f012d48` "Readme.md"

- Added a README describing the CLI and layout. No code.

## 2026-12-26 06:35: `8535331` "first step completeion"

- Added the T1–T6 pipeline, local KB (22 products, 26 CVEs), and CLI.
- Added CRF NER, LTR ranking, evaluation with ablations, and D1–D5 corpora.
- Added web attack rules, HTTP parsing, correlation, redaction, and HTML reports.
- Added the Flask API, analyst UI, and SQLite run store.
- Added dataset generators, NVD sync, tests, and design documents.

## 2026-12-26 07:19: `6722484` "second draft"

- Added auditd parsing, host detection, DNS tunnel detection, host baseline, and a Sigma subset engine.
- Added slow brute-force and lateral-movement correlation.
- Removed behaviour cues for CVE-2018-15473.
- Added `data/samples/linux_test3_logs.txt`.

## 2026-12-26 08:07: `f8a937f`

- Added `--baseline-until` and excluded rule hits from baseline fitting.
- Added `eval_ait.py` and `run_ait.sh` for russellmitchell.

## 2026-12-29 02:55: `66bdfbc` (tag `ait-frozen-eval`)

- Generalized AIT scoring to any scenario with label-derived periods.
- Replaced user-agent scan detection with behavioural detection.
- Added Apache error log parsing and audit privilege-switch detection.

## 2026-12-29 03:26: `9fc6340`

- Published frozen scores for russellmitchell and wardbeck.

## 2026-12-29 03:47: `48f5aac`

- Published the provisional Wardbeck comparison against AMiner.

## 2026-12-29 (committed 2026-12-30)

- Added the scripts behind the AMiner comparison and `score_compare.py`.
- Added the device health utility in `src/cyberlens/utility/` and `data/device_solutions.json`.
- Added `inspect`, `app`, and `chat` commands.
- Added the browser dashboard at `/app`, the `/api/device/*` routes, and the BYOK assistant.
- Added the Tkinter desktop dashboard.
- Added 17 tests and device fixtures.
- Ignored `byok.json` and `.cyberlens/`.

## 2026-12-30

- Added handover documentation in `docs/` and updated `README.md`.
- Fixed AI provider switching, the Groq User-Agent block, retired Groq and Anthropic default models, the Anthropic system prompt, and chat timeout handling.
- Device utility 0.3.0: whole-block OOM parsing, ranked memory users, duplicate merging, confidence-labeled causes, evidence-only links, facts-based AI context, and advice fitted to distro, filesystem, and swap.
- Reworked both dashboards with search and filters, plain-language titles, an overview and technical details tab, copy buttons, and guided assistant setup.
- Added a downloadable zip of the desktop app and a download website on Vercel at https://cyberlens-download.vercel.app.
