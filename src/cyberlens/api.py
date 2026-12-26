from __future__ import annotations

import json
from pathlib import Path

from cyberlens import t1_normalize, t2_ner, t3_slots, t4_link, t5_rank, t6_explain
from cyberlens.eval import run_eval
from cyberlens.kb import KnowledgeBase, KnowledgeBaseError
from cyberlens.options import PipelineOptions
from cyberlens.pipeline import analyze_text
from cyberlens.report import render_html
from cyberlens.storage import RunStore

VALID_NER_BACKENDS = ("auto", "regex", "crf")
VALID_RANKERS = ("auto", "bm25", "ltr")

SAMPLES: list[dict[str, str]] = [
    {
        "id": "apache-banner",
        "label": "Apache 2.4.49 banner",
        "text": "Apache/2.4.49 (Unix) configured -- resuming normal operations",
    },
    {
        "id": "ssh-auth-failure",
        "label": "SSH auth failure",
        "text": "Aug 11 13:21 sshd[1245]: Failed password for admin from 192.168.1.10 port 55231",
    },
    {
        "id": "openssl-heartbleed",
        "label": "OpenSSL Heartbleed",
        "text": "OpenSSL 1.0.1f server banner detected heartbeat",
    },
    {
        "id": "sudo-privesc",
        "label": "Sudo privilege escalation",
        "text": "Aug 12 09:14 host1 sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/sudoedit 1.8.31",
    },
    {
        "id": "multi-line-syslog",
        "label": "Multi-line syslog",
        "text": (
            "Aug 11 13:21 sshd[1245]: Failed password for admin from 192.168.1.10 port 55231\n"
            "Apache/2.4.49 (Unix) configured -- resuming normal operations\n"
            "OpenSSL 1.0.1f server banner detected heartbeat\n"
            "cron[8]: (root) CMD (/usr/lib/sysstat/sa1)"
        ),
    },
]


def _default_data_dir() -> Path:
    return Path(__file__).resolve().parents[2] / "data"


def _parse_bool(val, default: bool = False) -> bool:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    return str(val).strip().lower() in {"1", "true", "yes", "on"}


def create_api_blueprint(
    data_dir: Path | None = None,
    store: RunStore | None = None,
):
    from flask import Blueprint, Response, jsonify, request

    root = data_dir or _default_data_dir()
    run_store = store or RunStore(root / "cyberlens_runs.db")
    bp = Blueprint("api", __name__, url_prefix="/api")

    def _error(message: str, status: int = 400):
        return jsonify({"error": message, "status": status}), status

    def _load_kb() -> tuple[KnowledgeBase | None, str | None]:
        try:
            return KnowledgeBase(root), None
        except KnowledgeBaseError as exc:
            return None, str(exc)

    def _build_options(raw_ner: str | None, raw_ranker: str | None, extra: dict | None = None):
        ner = (raw_ner or "auto").strip().lower()
        ranker = (raw_ranker or "auto").strip().lower()
        if ner not in VALID_NER_BACKENDS:
            return None, f"Invalid ner_backend '{ner}'. Choose from {VALID_NER_BACKENDS}."
        if ranker not in VALID_RANKERS:
            return None, f"Invalid ranker '{ranker}'. Choose from {VALID_RANKERS}."
        ex = extra or {}
        opts = PipelineOptions(
            ner_backend=ner,
            ranker=ranker,
            skip_t1=_parse_bool(ex.get("skip_t1"), False),
            skip_linking=_parse_bool(ex.get("skip_linking"), False),
            skip_version_gate=_parse_bool(ex.get("skip_version_gate"), False),
        )
        return opts, None

    @bp.get("/health")
    def health():
        from cyberlens.t2_ner_crf import MODEL_VERSION as CRF_VER
        from cyberlens.t2_ner_crf import model_available as crf_ready
        from cyberlens.t5_rank_ltr import MODEL_VERSION as LTR_VER
        from cyberlens.t5_rank_ltr import model_available as ltr_ready

        kb, kb_err = _load_kb()
        return jsonify(
            {
                "status": "ok" if kb is not None else "degraded",
                "offline": True,
                "kb": {
                    "available": kb is not None,
                    "version": kb.version if kb else None,
                    "product_count": len(kb.products) if kb else 0,
                    "cve_count": len(kb.cves) if kb else 0,
                    "error": kb_err,
                },
                "models": {
                    "t1": t1_normalize.MODEL_VERSION,
                    "t2_default": t2_ner.MODEL_VERSION,
                    "t2_crf": {"version": CRF_VER, "available": crf_ready(root)},
                    "t3": t3_slots.MODEL_VERSION,
                    "t4": t4_link.MODEL_VERSION,
                    "t5_bm25": t5_rank.MODEL_VERSION,
                    "t5_ltr": {"version": LTR_VER, "available": ltr_ready(root)},
                    "t6": t6_explain.MODEL_VERSION,
                },
                "runs_stored": run_store.count(),
            }
        )

    @bp.get("/samples")
    def samples():
        return jsonify({"samples": SAMPLES})

    @bp.route("/analyze", methods=["GET", "POST"])
    def analyze():
        extra: dict = {}
        if request.is_json:
            payload = request.get_json(silent=True)
            if not isinstance(payload, dict):
                return _error("Request JSON body must be an object.", 400)
            log_text = str(payload.get("text", ""))
            source_name = str(payload.get("source_name") or "api")
            raw_ner = payload.get("ner_backend", request.args.get("ner_backend", "auto"))
            raw_ranker = payload.get("ranker", request.args.get("ranker", "auto"))
            save = _parse_bool(payload.get("save"), True)
            extra = payload
        else:
            log_text = request.get_data(as_text=True) or request.args.get("q", "")
            source_name = request.args.get("source_name", "api")
            raw_ner = request.args.get("ner_backend", "auto")
            raw_ranker = request.args.get("ranker", "auto")
            save = _parse_bool(request.args.get("save"), False)

        opts, err = _build_options(raw_ner, raw_ranker, extra)
        if err:
            return _error(err, 400)
        assert opts is not None

        result = analyze_text(log_text, data_dir=root, options=opts)
        body = result.to_dict()
        if save and log_text.strip():
            meta = run_store.save_run(
                log_text,
                result,
                source_name=source_name,
                ner_backend=opts.ner_backend,
                ranker=opts.ranker,
            )
            body["run_id"] = meta["run_id"]
            body["created_at"] = meta["created_at"]
            body["source_name"] = meta["source_name"]
        return jsonify(body)

    @bp.post("/analyze/file")
    def analyze_upload():
        if "file" not in request.files:
            return _error("Missing multipart field 'file'.", 400)
        uploaded = request.files["file"]
        filename = uploaded.filename or "upload.log"
        raw_bytes = uploaded.read()
        if not raw_bytes:
            return _error("Uploaded file is empty.", 400)
        log_text = raw_bytes.decode("utf-8", errors="replace")

        opts, err = _build_options(
            request.form.get("ner_backend", "auto"),
            request.form.get("ranker", "auto"),
            request.form.to_dict(),
        )
        if err:
            return _error(err, 400)
        assert opts is not None

        save = _parse_bool(request.form.get("save"), True)
        result = analyze_text(log_text, data_dir=root, options=opts)
        body = result.to_dict()
        body["source_name"] = filename
        if save and log_text.strip():
            meta = run_store.save_run(
                log_text,
                result,
                source_name=filename,
                ner_backend=opts.ner_backend,
                ranker=opts.ranker,
            )
            body["run_id"] = meta["run_id"]
            body["created_at"] = meta["created_at"]
        return jsonify(body)

    @bp.get("/runs")
    def list_runs():
        try:
            limit = int(request.args.get("limit", "50"))
            offset = int(request.args.get("offset", "0"))
        except ValueError:
            return _error("Query parameters 'limit' and 'offset' must be integers.", 400)
        return jsonify(
            {
                "total": run_store.count(),
                "limit": limit,
                "offset": offset,
                "runs": run_store.list_runs(limit=limit, offset=offset),
            }
        )

    @bp.get("/runs/<run_id>")
    def get_run(run_id: str):
        row = run_store.get_run(run_id)
        if row is None:
            return _error(f"Run '{run_id}' not found.", 404)
        return jsonify(row)

    @bp.delete("/runs/<run_id>")
    def delete_run(run_id: str):
        if not run_store.delete_run(run_id):
            return _error(f"Run '{run_id}' not found.", 404)
        return jsonify({"deleted": True, "run_id": run_id})

    @bp.get("/runs/<run_id>/export.json")
    def export_run_json(run_id: str):
        row = run_store.get_run(run_id)
        if row is None:
            return _error(f"Run '{run_id}' not found.", 404)
        payload = json.dumps(row["result"], indent=2)
        return Response(
            payload,
            status=200,
            mimetype="application/json",
            headers={"Content-Disposition": f'attachment; filename="cyberlens-{run_id}.json"'},
        )

    @bp.get("/runs/<run_id>/report.html")
    def export_run_html(run_id: str):
        row = run_store.get_run(run_id)
        if row is None:
            return _error(f"Run '{run_id}' not found.", 404)
        opts = PipelineOptions(
            ner_backend=row["ner_backend"] if row["ner_backend"] in VALID_NER_BACKENDS else "auto",
            ranker=row["ranker"] if row["ranker"] in VALID_RANKERS else "auto",
        )
        # Re-render HTML from preserved immutable raw_text for exact span highlighting.
        result = analyze_text(row["raw_text"], data_dir=root, options=opts)
        html_doc = render_html(result, source_name=row["source_name"])
        return Response(
            html_doc,
            status=200,
            mimetype="text/html",
            headers={"Content-Disposition": f'inline; filename="cyberlens-{run_id}.html"'},
        )

    @bp.get("/kb/meta")
    def kb_meta():
        kb, kb_err = _load_kb()
        meta_path = root / "kb_meta.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
        if kb is None:
            return jsonify({"available": False, "error": kb_err, "meta": meta}), 503
        return jsonify(
            {
                "available": True,
                "version": kb.version,
                "product_count": len(kb.products),
                "cve_count": len(kb.cves),
                "meta": meta,
            }
        )

    @bp.get("/kb/products")
    def kb_products():
        kb, kb_err = _load_kb()
        if kb is None:
            return _error(kb_err or "Vulnerability intelligence unavailable", 503)
        q = (request.args.get("q") or "").strip().lower()
        items = []
        for p in kb.products:
            if q:
                hay = " ".join([p.product_id, p.vendor, p.name, p.cpe, *p.aliases]).lower()
                if q not in hay:
                    continue
            items.append(
                {
                    "product_id": p.product_id,
                    "vendor": p.vendor,
                    "name": p.name,
                    "cpe": p.cpe,
                    "aliases": p.aliases,
                    "cve_count": len(kb.cves_for_product(p.product_id)),
                }
            )
        return jsonify({"kb_version": kb.version, "count": len(items), "products": items})

    @bp.get("/kb/cves")
    def kb_cves():
        kb, kb_err = _load_kb()
        if kb is None:
            return _error(kb_err or "Vulnerability intelligence unavailable", 503)
        product_id = (request.args.get("product_id") or "").strip().lower()
        severity = (request.args.get("severity") or "").strip().upper()
        q = (request.args.get("q") or "").strip().lower()
        items = []
        for c in kb.cves:
            if product_id and c.product_id.lower() != product_id:
                continue
            if severity and (c.severity or "").upper() != severity:
                continue
            if q:
                hay = " ".join([c.cve_id, c.product_id, c.description, c.cwe or ""]).lower()
                if q not in hay:
                    continue
            items.append(
                {
                    "cve_id": c.cve_id,
                    "product_id": c.product_id,
                    "description": c.description,
                    "affected_versions": c.affected_versions,
                    "version_min": c.version_min,
                    "version_max": c.version_max,
                    "severity": c.severity,
                    "cwe": c.cwe,
                    "cvss": c.cvss,
                }
            )
        return jsonify({"kb_version": kb.version, "count": len(items), "cves": items})

    @bp.get("/kb/cves/<cve_id>")
    def kb_cve_detail(cve_id: str):
        kb, kb_err = _load_kb()
        if kb is None:
            return _error(kb_err or "Vulnerability intelligence unavailable", 503)
        rec = kb.get_cve(cve_id.upper())
        if rec is None:
            return _error(f"CVE '{cve_id}' not found in local KB.", 404)
        return jsonify(
            {
                "kb_version": kb.version,
                "cve": {
                    "cve_id": rec.cve_id,
                    "product_id": rec.product_id,
                    "description": rec.description,
                    "affected_versions": rec.affected_versions,
                    "version_min": rec.version_min,
                    "version_max": rec.version_max,
                    "severity": rec.severity,
                    "cwe": rec.cwe,
                    "cvss": rec.cvss,
                },
            }
        )

    @bp.get("/eval")
    def eval_latest():
        reports_dir = root.parent / "reports"
        latest = reports_dir / "eval_latest.json"
        if not latest.exists():
            return _error("No evaluation report found. POST /api/eval/run to generate one.", 404)
        return jsonify(json.loads(latest.read_text(encoding="utf-8")))

    @bp.post("/eval/run")
    def eval_trigger():
        payload = request.get_json(silent=True) if request.is_json else {}
        ablation = _parse_bool((payload or {}).get("ablation", request.args.get("ablation")), True)
        try:
            report = run_eval(data_dir=root, ablation=ablation)
        except KnowledgeBaseError as exc:
            return _error(str(exc), 503)
        return jsonify(report)

    return bp
