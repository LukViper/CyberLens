# AI Handover Briefing

Read this first. It reflects the audit of 2026-12-30 at commit `48f5aac` plus uncommitted work. Run `git status` and `git log --oneline -10` to see what changed since.

## What this is

CyberLens is a local Python 3.10+ application with two independent products behind one CLI:

1. **Security log analysis.** Turns raw log lines into normalized events, links software to a closed catalog of 22 products, ranks CVEs from a 26-record local store, and adds attack alerts. It began as a university NLP project.
2. **Device health.** Reads the current computer's logs, explains crashes, suggests fixes, and offers an optional AI chat using the user's own key.

It is a single-user research prototype. There is no authentication, CI, container, or deployment.

## Current state

- All 70 tests pass on the audited machine.
- The security product, the device product, and the AMiner comparison scripts are committed. After changing the device app, rebuild the download with `python scripts/build_release.py` (see [DEPLOYMENT.md](DEPLOYMENT.md)).
- Windows support, the BYOK assistant, NVD sync, the AIT comparison, and the UpdateGuard bridge are partial.
- The web server must stay on localhost.

## How it works

**Security:** `analyze_text()` in `src/cyberlens/pipeline.py` runs T1 classification, T2 NER, T3 slots, and T4 linking per line. It then runs rule detectors, fits and applies a baseline, ranks CVEs (T5), assigns confidence and an explanation (T6), and correlates events.

**Device:** `inspect_device()` in `src/cyberlens/utility/inspect.py` collects identity and logs, detects incidents with regexes and an OOM block parser, assesses each cause with a confidence label, builds system-specific advice, and picks a primary problem. Callers save the report for chat.

## Entry points

| Entry | Target |
| --- | --- |
| `cyberlens` / `python -m cyberlens.cli` | `main` in `src/cyberlens/cli.py` |
| Library | `cyberlens.analyze_text`, `cyberlens.analyze_file` |
| Web | `create_app` and `serve` in `src/cyberlens/webapp.py` |
| Device library | `cyberlens.utility.inspect_device` |
| Desktop | `launch_desktop` in `src/cyberlens/desktop_app.py` |
| Evaluation | `run_eval` in `src/cyberlens/eval.py`; `eval_ait.py` |

## Key files

| Path | Why it matters |
| --- | --- |
| `src/cyberlens/pipeline.py`, `src/cyberlens/schema.py` | Orchestration and output contract |
| `src/cyberlens/t5_rank.py`, `src/cyberlens/t6_explain.py` | CVE gating and confidence |
| `src/cyberlens/correlate.py`, `src/cyberlens/host_detect.py`, `src/cyberlens/attack_detect.py` | Detection behavior |
| `src/cyberlens/api.py`, `src/cyberlens/storage.py` | REST API and SQLite |
| `src/cyberlens/device_api.py`, `src/cyberlens/device_ui.py` | Browser dashboard |
| `src/cyberlens/dashboard.py`, `src/cyberlens/desktop_app.py` | Desktop dashboard |
| `src/cyberlens/utility/detect.py`, `oom.py`, `diagnose.py`, `advice.py` | Device diagnosis |
| `src/cyberlens/utility/byok.py`, `src/cyberlens/utility/ai_chat.py` | Credentials and AI calls |
| `data/` | KB, corpora, rules, samples. Required at runtime. |
| `tests/` | pytest suite and fixtures |

## Architectural decisions to respect

- CVE IDs come only from `data/cve_store.json`.
- `analyze_text` is offline and needs only the standard library.
- Confidence is ordinal and separate from severity.
- Regex NER is the default. LTR is used automatically when `data/models/t5_ltr.pkl` exists.
- The device utility stays separate from the NLP pipeline.
- Both products are read-only toward the systems they inspect.

Reasons are in [DECISIONS_AND_HISTORY.md](DECISIONS_AND_HISTORY.md).

## Do not break

- The `kb.known_cve` guard and `evidence_allows_cve` gating. A bare `sshd` line must not produce a CVE.
- One-to-one alignment of `events[i]` and `findings[i]`.
- `AnalysisResult` and `HealthReport` JSON field names, and the warning strings from `System_rules.md`.
- The `ALLOWED_COMMANDS` allowlist and the rule that fixes are never applied automatically.
- Masking of the API key in `public_dict()`.
- Published results in `ait/russellmitchell/`, `ait/wardbeck/`, `ait/compare/scores/`, and the `ait-frozen-eval` tag.
- Exclusion of `data/datasets/real/` from training.

## Limitations

- Tiny KB and corpora. Some validation rows duplicate training rows.
- AIT recall depends almost entirely on HTTP scan correlation.
- Batch processing at roughly 500 lines per second.
- Device diagnosis is tuned to one NVIDIA laptop.
- Only editable installs find `data/`.

## Known bugs to remember

- **SEC-1:** any website can use the local device API to read reports and change AI settings.
- **BUG-1:** correlation crashes on mixed timestamped and untimestamped lines.
- **BUG-2:** `--ranker ltr` crashes without a trained model.
- **DEV-1, DEV-13:** empty scans look clean, and OOM processes often lack command lines.

Full list: [KNOWN_ISSUES_AND_ROADMAP.md](KNOWN_ISSUES_AND_ROADMAP.md).

## Most recent work

The Tkinter desktop dashboard (`src/cyberlens/desktop_app.py`, `src/cyberlens/dashboard.py`) became the default for `cyberlens app`, with the browser version moved behind `--browser`. AI provider switching was then fixed in `byok.py` and both dashboards. The last commit published the AMiner comparison.

## Recommended first task

**Close SEC-1 in the local web server.**

1. In `create_app()`, add an opt-in parameter for the device blueprint. Enable it only from `cli._app` for `--browser`.
2. Default CORS to off. Keep `CYBERLENS_CORS_ORIGIN` as an opt-in.
3. Reject device API requests whose `Host` is not a loopback name or whose `Origin` differs from the server's own origin.
4. Done: `save_settings()` and `load_settings()` no longer send a key to a changed provider or `base_url`.
5. Update `test_health_and_cors` and the clients in `tests/test_device_app.py`, and add regression tests.

Done when `cyberlens serve` returns 404 for `/api/device/report`, `cyberlens app --browser` still works, and a changed `base_url` cannot receive the old key.

## After that

| Order | Task | Depends on |
| --- | --- | --- |
| 1 | Self-contained tests | Preserved work |
| 2 | Remaining BYOK work (BUG-6, SEC-3) | First task |
| 3 | CI | Self-contained tests |
| 4 | BUG-1, BUG-2, BUG-3, SEC-5 | Self-contained tests |
| 5 | Device accuracy (DEV-1, DEV-7, DEV-13) | Self-contained tests |
| 6 | Packaging, Windows validation, evaluation integrity | See roadmap |

## Verifying changes

```bash
source .venv/bin/activate
# Once per checkout:
cyberlens train t2 && cyberlens train t5 && cyberlens eval
CYBERLENS_CONFIG_DIR="$(mktemp -d)" pytest -q
python scripts/generate_datasets.py --validate-real
python eval_ait.py --self-test
cyberlens analyze data/samples/dummy_logs.txt
```

After NLP changes run `cyberlens eval --ablation` and compare with [TECHNICAL_REFERENCE.md](TECHNICAL_REFERENCE.md) section 11. After UI changes exercise the affected dashboard by hand.

## Instructions for future agents

- Trust code over the root design documents. `Updated task.md` and `reports/EVAL_REPORT.md` are stale.
- Set `CYBERLENS_CONFIG_DIR` to a temporary directory when testing. Never print `byok.json`.
- Do not run `scripts/sync_nvd_cves.py`, `run_ait.sh`, or `ait/compare/score_wardbeck.py` casually. They overwrite tracked data.
- Edit `scripts/generate_datasets.py` or `scripts/build_real_validation.py` to change corpora, then regenerate.
- Bump a module's `MODEL_VERSION` when its behavior changes.
- A new CVE reachable without a version needs cues in `t5_rank._BEHAVIOUR`. A new incident kind needs an entry in `data/device_solutions.json`, and optionally a branch in `assess` and a builder in `advice.py`. Link incidents only with shared evidence, and give every `change` step a warning.
- Apply dashboard changes to both UIs. Put shared wording and ordering in `src/cyberlens/dashboard_view.py`.
- Use `MapRunner` and injected `fetcher` or `opener` in tests. Avoid live network calls.
- Do not add LLM calls or network access to `analyze_text`.
- Do not commit `ait/compare/logdata-anomaly-miner/` or `ait/compare/aminer-runtime/`; AMiner is third-party GPL code.
- Ask before committing. Update these documents with your change.

## Documentation

- [PROJECT_OVERVIEW.md](PROJECT_OVERVIEW.md)
- [ARCHITECTURE.md](ARCHITECTURE.md)
- [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md)
- [TECHNICAL_REFERENCE.md](TECHNICAL_REFERENCE.md)
- [DEVELOPMENT_SETUP.md](DEVELOPMENT_SETUP.md)
- [DEPLOYMENT.md](DEPLOYMENT.md)
- [DECISIONS_AND_HISTORY.md](DECISIONS_AND_HISTORY.md)
- [KNOWN_ISSUES_AND_ROADMAP.md](KNOWN_ISSUES_AND_ROADMAP.md)
- [CHANGELOG.md](CHANGELOG.md)
