# Deployment

## Download website

The static download site is live at https://cyberlens-download.vercel.app (Vercel project `cyberlens-download`). It serves `website/public/` as configured in the root `vercel.json`. Pushes to `master` deploy automatically. The Flask server and the device API are not hosted.

```bash
python scripts/build_release.py   # rebuild website/public/downloads/ from src/, data/, and packaging/
python scripts/build_sample.py    # refresh the sample report on the site
python -m http.server 8765 -d website/public   # preview locally
vercel deploy --prod              # manual deploy from the repository root
```

The zip holds only the desktop app, its modules, and `data/device_solutions.json`. It needs Python 3.10+ with Tkinter on the user's computer. `tests/test_release.py` fails when the committed zip is stale.

## Current state of the application

CyberLens itself runs locally. The table records the audit before the download site existed.

| Area | Finding | Basis |
| --- | --- | --- |
| Source hosting | Public GitHub repository `LukViper/CyberLens`, branch `master` | Confirmed |
| Application hosting | None known | No config in repo; GitHub showed no homepage, Pages site, or deployments |
| Frontend hosting | None. Pages are served by the Flask process | Code |
| Database hosting | None. Local SQLite file | Code |
| Domain and DNS | None discoverable | Repo and GitHub metadata |
| CI/CD | None. No `.github/` directory or other pipeline | Repo |
| Containers | None for CyberLens | Repo |
| Package publishing | None known | No release config |

The only hosting-oriented code is `PORT` handling in `src/cyberlens/webapp.py`: when `PORT` is set and `--host` is omitted, the server binds `0.0.0.0`. That suggests a platform-as-a-service target was considered. Whether the app was ever deployed is **unknown**.

## Before any network exposure

The server is unsafe on a shared network in its current form:

- There is no authentication. Anyone who can reach it can read and delete stored logs.
- CORS allows every origin by default.
- `create_app()` always mounts the device API, which exposes the host's logs and the AI settings. A caller can redirect the stored API key (SEC-1).
- `serve()` uses the Flask development server.

Fix SEC-1 and SEC-2 in [KNOWN_ISSUES_AND_ROADMAP.md](KNOWN_ISSUES_AND_ROADMAP.md) first.

## Configuration

| Variable | Purpose |
| --- | --- |
| `PORT` | Listen port; also switches the default bind to `0.0.0.0` |
| `CYBERLENS_DB` | SQLite file location |
| `CYBERLENS_CORS_ORIGIN` | Allowed CORS origin |
| `CYBERLENS_CONFIG_DIR` | Location of `byok.json` and `last_health_report.json` |
| `CYBERLENS_AI_PROVIDER`, `CYBERLENS_AI_BASE_URL`, `CYBERLENS_AI_MODEL` | AI provider selection |
| `CYBERLENS_AI_API_KEY` | Secret AI key |

## Build and start

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[web]"
.venv/bin/cyberlens serve --host 127.0.0.1 --port 8080
```

Add the `ml` extra and run `cyberlens train t2` and `cyberlens train t5` if learned models are wanted. Keep the checkout in place, because the code reads `data/` beside `src/` and writes `reports/`.

`create_app()` could serve as a WSGI factory. No WSGI server is declared or tested.

## Health check

```bash
curl -s http://127.0.0.1:8080/api/health
```

Check that the JSON field `status` equals `ok`. A missing knowledge base still returns HTTP 200 with `status: "degraded"`.

## Dependencies

- A writable location for the SQLite file and for `reports/`.
- Network access only for optional NVD sync, web lookup, and AI chat.
- Device inspection needs direct access to the host's logs and tools, so it does not suit a container or remote host.

## Backup and recovery

No backup tooling exists. Recommended manual procedure:

| Asset | Backup | Recovery |
| --- | --- | --- |
| Source, KB, datasets | Git | `git clone` |
| Uncommitted work | Copy the working tree or commit it | Restore the copy |
| `data/cyberlens_runs.db` | Copy while the server is stopped | Put the file back |
| `data/models/*.pkl` | Not needed | `cyberlens train t2` and `cyberlens train t5` |
| `byok.json` | Do not copy casually; it holds a secret | Re-enter the key |
| Local AMiner assets in `ait/compare/` | Copy manually | No documented rebuild |

Database backups contain raw, unmasked logs. After an unwanted NVD sync, `git restore data/cve_store.json data/kb_meta.json` returns the curated KB.

## Limitations

- Single process with synchronous requests and in-memory device state.
- No rate limiting, TLS, retention policy, or structured logging.
- SQLite suits one host only.
- Unpinned dependencies.

## Redeploy from scratch (local)

1. Install Python 3.10+ and Git.
2. `git clone https://github.com/LukViper/CyberLens.git && cd CyberLens`
3. Restore any local work that was not pushed.
4. `python3 -m venv .venv && source .venv/bin/activate`
5. `pip install -e ".[dev,ml,web]"`
6. `cyberlens train t2 && cyberlens train t5 && cyberlens eval`
7. `CYBERLENS_CONFIG_DIR="$(mktemp -d)" pytest -q`
8. Restore the SQLite backup to `data/cyberlens_runs.db` if needed.
9. `cyberlens serve --host 127.0.0.1 --port 8080`
10. Confirm `/api/health` reports `ok`.
