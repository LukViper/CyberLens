from __future__ import annotations

import html
import json
import os
from pathlib import Path

from cyberlens.api import SAMPLES, create_api_blueprint
from cyberlens.options import PipelineOptions
from cyberlens.pipeline import analyze_text
from cyberlens.report import render_html_fragment
from cyberlens.storage import RunStore

_PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>CyberLens Analyst</title>
  <style>
    body { font-family: ui-sans-serif, system-ui, sans-serif; margin: 2rem auto; max-width: 980px; padding: 0 1.25rem; background: #0f1419; color: #e7ecf3; }
    h1, h2, h3 { color: #8bd3ff; }
    small, .meta { color: #9aa7b5; font-size: 0.92rem; font-weight: 400; }
    textarea { width: 100%; min-height: 7.5rem; font-family: ui-monospace, monospace; font-size: 0.9rem; background: #1b232c; color: #e7ecf3; border: 1px solid #2e3b4b; border-radius: 8px; padding: 0.75rem; box-sizing: border-box; }
    .controls { display: flex; flex-wrap: wrap; gap: 0.75rem; align-items: center; margin: 0.75rem 0 1rem; }
    select, button { background: #1b232c; color: #e7ecf3; border: 1px solid #39485a; border-radius: 6px; padding: 0.45rem 0.8rem; font-size: 0.9rem; cursor: pointer; }
    button.primary { background: #1e6091; border-color: #2b7bb9; font-weight: 600; }
    button.primary:hover { background: #2673ad; }
    button.sample { font-size: 0.82rem; padding: 0.3rem 0.6rem; color: #b7d8f0; }
    button.sample:hover { border-color: #8bd3ff; }
    .samples { display: flex; flex-wrap: wrap; gap: 0.45rem; align-items: center; margin-bottom: 0.75rem; }
    .evidence { font-family: ui-monospace, monospace; background: #1b232c; padding: 0.9rem; border-radius: 8px; overflow-x: auto; }
    pre { white-space: pre-wrap; background: #1b232c; padding: 0.9rem; border-radius: 8px; font-size: 0.88rem; }
    section { border-bottom: 1px solid #2a3542; padding-bottom: 1.25rem; margin-bottom: 1.25rem; }
    mark { background: #f5c54255; color: inherit; padding: 0 0.18em; border-radius: 3px; }
    code { color: #9dffb0; }
    .warn { color: #ffb86c; }
  </style>
</head>
<body>
  <h1>CyberLens Analyst</h1>
  <p class="meta">Offline-first NLP pipeline (T1–T6) — CVE IDs come strictly from the local knowledge base.</p>
  <div class="samples">
    <span class="meta">Samples:</span>
    __SAMPLES__
  </div>
  <form method="post">
    <label for="log"><strong>Log lines</strong></label>
    <textarea id="log" name="log" placeholder="Paste Linux syslog, auth logs, or software banners...">__LOG_TEXT__</textarea>
    <div class="controls">
      <label>NER:
        <select name="ner_backend">__NER_OPTIONS__</select>
      </label>
      <label>Ranker:
        <select name="ranker">__RANKER_OPTIONS__</select>
      </label>
      <button class="primary" type="submit">Analyze</button>
    </div>
  </form>
  __BODY__
  <script>
    function loadSample(text) {
      document.getElementById('log').value = text;
    }
  </script>
</body>
</html>"""


def _select_options(choices: tuple[str, ...], selected: str) -> str:
    return "".join(
        f'<option value="{c}"{" selected" if c == selected else ""}>{c}</option>'
        for c in choices
    )


def _sample_buttons() -> str:
    parts = []
    for sample in SAMPLES:
        js_arg = html.escape(json.dumps(sample["text"]), quote=True)
        parts.append(
            f'<button class="sample" type="button" onclick="loadSample({js_arg})">{html.escape(sample["label"])}</button>'
        )
    return "".join(parts)


def _render_page(log_text: str, body: str, ner_backend: str = "auto", ranker: str = "auto") -> str:
    return (
        _PAGE.replace("__SAMPLES__", _sample_buttons())
        .replace("__LOG_TEXT__", log_text)
        .replace("__NER_OPTIONS__", _select_options(("auto", "regex", "crf"), ner_backend))
        .replace("__RANKER_OPTIONS__", _select_options(("auto", "bm25", "ltr"), ranker))
        .replace("__BODY__", body)
    )


def create_app(
    data_dir: Path | None = None,
    db_path: Path | None = None,
    cors_origin: str | None = None,
):
    try:
        from flask import Flask, jsonify, request
    except ImportError as exc:
        raise RuntimeError("Install optional web deps: pip install -e '.[web]'") from exc

    root = data_dir or Path(__file__).resolve().parents[2] / "data"
    env_db = os.environ.get("CYBERLENS_DB")
    resolved_db = db_path or (Path(env_db) if env_db else root / "cyberlens_runs.db")
    store = RunStore(resolved_db)

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024  # 5 MB log upload cap
    app.register_blueprint(create_api_blueprint(data_dir=root, store=store))
    from cyberlens.device_api import create_device_blueprint

    app.register_blueprint(create_device_blueprint({}))

    origin = cors_origin if cors_origin is not None else os.environ.get("CYBERLENS_CORS_ORIGIN", "*")

    @app.after_request
    def _add_cors(response):
        if request.path.startswith("/api/"):
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"
        return response

    @app.errorhandler(413)
    def _too_large(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Uploaded payload exceeds 5 MB limit.", "status": 413}), 413
        return _render_page("", "<p class='warn'>Uploaded payload exceeds 5 MB limit.</p>"), 413

    @app.errorhandler(404)
    def _not_found(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "API endpoint not found.", "status": 404}), 404
        return "Not Found", 404

    @app.get("/")
    def index():
        return _render_page("", "")

    @app.post("/")
    def analyze():
        log_text = request.form.get("log", "")
        ner_backend = request.form.get("ner_backend", "auto")
        ranker = request.form.get("ranker", "auto")
        if ner_backend not in ("auto", "regex", "crf"):
            ner_backend = "auto"
        if ranker not in ("auto", "bm25", "ltr"):
            ranker = "auto"
        if not log_text.strip():
            return _render_page(
                "",
                "<p class='warn'>Enter at least one log line.</p>",
                ner_backend=ner_backend,
                ranker=ranker,
            )
        opts = PipelineOptions(ner_backend=ner_backend, ranker=ranker)
        result = analyze_text(log_text, data_dir=root, options=opts)
        store.save_run(
            log_text,
            result,
            source_name="web-form",
            ner_backend=ner_backend,
            ranker=ranker,
        )
        body = render_html_fragment(result, "web")
        safe_log = html.escape(log_text)
        return _render_page(safe_log, body, ner_backend=ner_backend, ranker=ranker)

    return app


def serve(
    host: str | None = None,
    port: int | None = None,
    data_dir: Path | None = None,
    db_path: Path | None = None,
) -> None:
    env_port = os.environ.get("PORT")
    bind_host = host or ("0.0.0.0" if env_port else "127.0.0.1")
    bind_port = port if port is not None else int(env_port or "8080")
    app = create_app(data_dir=data_dir, db_path=db_path)
    app.run(host=bind_host, port=bind_port, debug=False)
