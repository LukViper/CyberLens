# Development Setup

Commands were checked on Fedora Linux with Python 3.14. Run them from the repository root.

## 1. Prerequisites

| Need | Requirement |
| --- | --- |
| Required | Git, Python 3.10 or newer with `venv` and `pip` |
| Desktop dashboard | Tkinter and a graphical display |
| Linux inspection | `journalctl`, `coredumpctl`; optionally `lspci`, `nvidia-smi`, `rpm` or `dpkg-query`, `dkms`, `fwupdmgr`, `dmesg` |
| Windows inspection | PowerShell and `wevtutil` (untested) |
| AIT evaluation | `bash`, `wget`, `unzip`, `md5sum`, GNU `stat`; roughly 0.5–0.8 GB per scenario download |

Typical OS packages (distribution conventions, not defined by the repository):

```bash
sudo dnf install python3 python3-tkinter pciutils wget unzip   # Fedora
sudo apt install python3-venv python3-tk pciutils wget unzip   # Debian/Ubuntu
```

## 2. Clone

```bash
git clone https://github.com/LukViper/CyberLens.git
cd CyberLens
```

## 3. Install dependencies

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev,ml,web]"
```

Use an editable install. A regular install does not include `data/`. Without installing, `PYTHONPATH=src python -m cyberlens.cli` works if dependencies are present.

Prepare the artifacts that the full test suite expects:

```bash
cyberlens train t2
cyberlens train t5
cyberlens eval
```

The datasets are committed. `python scripts/build_real_validation.py --build-real` is only needed after editing that script.

## 4. Environment variables

None are required. CyberLens reads the process environment directly.

```bash
export CYBERLENS_DB=/tmp/cyberlens-dev.db
export CYBERLENS_CORS_ORIGIN=http://127.0.0.1:8080
export CYBERLENS_CONFIG_DIR=/tmp/cyberlens-dev-config
```

For the AI assistant, use **Set up assistant** (or **Settings** in the assistant panel) in the dashboard or set `CYBERLENS_AI_PROVIDER`, `CYBERLENS_AI_MODEL`, and `CYBERLENS_AI_API_KEY`. For a custom endpoint add `CYBERLENS_AI_BASE_URL`. A local Ollama example:

```bash
export CYBERLENS_AI_PROVIDER=ollama
export CYBERLENS_AI_BASE_URL=http://127.0.0.1:11434/v1
export CYBERLENS_AI_MODEL=llama3.1
```

Set all three when a `byok.json` already exists, because stored values otherwise fill the gaps. See [TECHNICAL_REFERENCE.md](TECHNICAL_REFERENCE.md) section 3.

## 5. Database

No initialization step exists. `RunStore` creates `data/cyberlens_runs.db` and its table when the server starts. To reset, stop the server and delete that file.

## 6. Run locally

```bash
cyberlens analyze data/samples/sample_syslog.txt
cyberlens analyze data/samples/dummy_logs.txt --html report.html
echo "Apache/2.4.49 (Unix) configured" | cyberlens analyze --json

cyberlens serve --port 8080        # http://127.0.0.1:8080
curl http://127.0.0.1:8080/api/health
```

Device health:

```bash
cyberlens inspect --log-file tests/fixtures/device/linux_nvidia_crash.log --platform linux --json
cyberlens inspect                  # live scan
cyberlens app                      # Tkinter window
cyberlens app --browser            # open http://127.0.0.1:8090/app yourself
```

`inspect` exits 1 when it finds problems. Every scan overwrites `last_health_report.json`. The server has no auto-reload; restart it after code changes.

## 7. Tests

```bash
CYBERLENS_CONFIG_DIR="$(mktemp -d)" pytest -q
pytest -q tests/test_backend.py
python scripts/generate_datasets.py --validate-real
python eval_ait.py --self-test
```

| File | Tests | Covers |
| --- | --- | --- |
| `tests/test_pipeline.py` | 45 | NLP, detection, correlation, reporting, evaluation |
| `tests/test_backend.py` | 8 | REST API |
| `tests/test_device_utility.py` | 10 | Device inspection |
| `tests/test_device_app.py` | 5 | Device API and chat |
| `tests/test_desktop_dashboard.py` | 2 | Dashboard session and Tk rendering |

All 70 passed during the audit. On a fresh clone three fail until models are trained and `cyberlens eval` has run once. Setting `CYBERLENS_CONFIG_DIR` stops `test_cli_inspect_log_file_json` from overwriting your saved report. Tests rewrite `reports/eval_latest.json`. There is no linter, formatter, or type checker configured.

## 8. Build artifacts

```bash
pip wheel . --no-deps -w dist
```

The wheel builds but contains only Python code. An installation from it reports `kb-unavailable`, and device inspection fails. Distribute a source checkout with an editable install.

## 9. Docker

Not supported. The repository has no Dockerfile or Compose file. Container files under the local `ait/compare/logdata-anomaly-miner/` belong to AMiner.

## 10. AIT evaluation

```bash
bash run_ait.sh wardbeck
# Rescore existing data without touching tracked results:
python eval_ait.py --data-dir ait/wardbeck/data --out-dir /tmp/ait-out --dataset-name wardbeck
```

`run_ait.sh` overwrites the tracked files in `ait/<scenario>/`.

Comparison workflow, which depends on local-only assets:

```bash
python ait/wardbeck-v20/extract_v20.py
python ait/compare/prepare_splits.py
git worktree add .eval-frozen ait-frozen-eval   # skip if it exists
python ait/compare/run_cyberlens_frozen.py
ait/compare/.venv-aminer314/bin/python ait/compare/run_aminer_wardbeck.py both
python ait/compare/score_wardbeck.py            # overwrites tracked scores
```

`run_cyberlens_frozen.py` hardcodes an absolute path to the worktree. `run_aminer_wardbeck.py` needs `ait/compare/aminer-runtime/`, `ait/compare/.venv-aminer314/`, and `ait/compare/configs/`, whose setup is undocumented. To rescore stored output safely:

```bash
mkdir -p /tmp/scores && cp ait/compare/scores/*.csv /tmp/scores/
python score_compare.py ait/wardbeck-v20/data /tmp/scores
```

## 11. Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `cyberlens: command not found` | venv inactive | `source .venv/bin/activate` |
| `Install optional web deps` or `ml deps` | Extra missing | `pip install -e ".[dev,ml,web]"` |
| `Vulnerability intelligence unavailable` / `kb-unavailable` | `data/` not found | Reinstall with `-e` or pass `--data-dir data` |
| `FileNotFoundError` for `t5_ltr.pkl` | `--ranker ltr` without a model | `cyberlens train t5` or `--ranker bm25` |
| `ModuleNotFoundError: sklearn_crfsuite` or `sklearn` at runtime | Pickles exist without ML deps | Install the `ml` extra or remove `data/models/*.pkl` |
| `--ner-backend crf` reports `t2-regex...` | No CRF model | `cyberlens train t2` |
| `test_eval_endpoints` fails with 404 | No prior evaluation | `cyberlens eval` |
| `TypeError: '<' not supported` in `correlate.py` | Mixed timestamped lines (BUG-1) | Remove or timestamp the offending lines |
| `baseline_until must be YYYY-MM-DD...` | Bad format | Use `"2022-01-24 03:00:00"` |
| Server listens on all interfaces | `PORT` is set | Add `--host 127.0.0.1` |
| `No module named 'tkinter'` or `TclError` | Tk or display missing | Install Tk or use `cyberlens app --browser` |
| `AI is not configured` (exit 2) | No key, URL, or model | Configure AI settings |
| Saved AI settings seem ignored | `CYBERLENS_AI_*` set in the environment | Unset those variables |
| Scan reads no logs | Missing journal access or tools | Check `warnings` in `cyberlens inspect --json` |
| Device state appears in `./.cyberlens/` | Config directory not writable | Fix permissions or set `CYBERLENS_CONFIG_DIR` |
| `FileNotFoundError` for `device_solutions.json` | Non-editable install | Reinstall with `-e` |
