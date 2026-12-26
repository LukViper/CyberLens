from __future__ import annotations

import io
from pathlib import Path

from cyberlens.webapp import create_app


def _client(tmp_path: Path, data_dir: Path | None = None):
    app = create_app(data_dir=data_dir, db_path=tmp_path / "test_runs.db")
    return app.test_client()


def test_health_and_cors(tmp_path: Path):
    client = _client(tmp_path)
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.headers.get("Access-Control-Allow-Origin") == "*"
    data = resp.get_json()
    assert data["status"] == "ok"
    assert data["offline"] is True
    assert data["kb"]["available"] is True
    assert data["kb"]["product_count"] >= 20
    assert data["kb"]["cve_count"] >= 20
    assert "t2_crf" in data["models"]
    assert "t5_ltr" in data["models"]


def test_samples_endpoint(tmp_path: Path):
    client = _client(tmp_path)
    resp = client.get("/api/samples")
    assert resp.status_code == 200
    samples = resp.get_json()["samples"]
    assert len(samples) >= 4
    assert all("id" in s and "label" in s and "text" in s for s in samples)


def test_analyze_persists_run_and_exports(tmp_path: Path):
    client = _client(tmp_path)
    log_line = "Apache/2.4.49 (Unix) configured -- resuming normal operations"
    resp = client.post(
        "/api/analyze",
        json={
            "text": log_line,
            "source_name": "apache.log",
            "ner_backend": "regex",
            "ranker": "bm25",
            "save": True,
        },
    )
    assert resp.status_code == 200
    payload = resp.get_json()
    run_id = payload["run_id"]
    assert payload["source_name"] == "apache.log"
    assert payload["findings"][0]["candidate_cves"]

    # List runs
    runs_resp = client.get("/api/runs")
    assert runs_resp.status_code == 200
    runs_data = runs_resp.get_json()
    assert runs_data["total"] == 1
    assert runs_data["runs"][0]["run_id"] == run_id

    # Get single run
    detail = client.get(f"/api/runs/{run_id}")
    assert detail.status_code == 200
    detail_json = detail.get_json()
    assert detail_json["raw_text"] == log_line
    assert detail_json["result"]["input_sha256"] == payload["input_sha256"]

    # Export JSON
    exp_json = client.get(f"/api/runs/{run_id}/export.json")
    assert exp_json.status_code == 200
    assert "attachment;" in exp_json.headers.get("Content-Disposition", "")
    assert exp_json.get_json()["input_sha256"] == payload["input_sha256"]

    # Export HTML
    exp_html = client.get(f"/api/runs/{run_id}/report.html")
    assert exp_html.status_code == 200
    assert b"<!DOCTYPE html>" in exp_html.data
    assert b"<mark" in exp_html.data

    # Delete run
    del_resp = client.delete(f"/api/runs/{run_id}")
    assert del_resp.status_code == 200
    assert del_resp.get_json()["deleted"] is True
    assert client.get(f"/api/runs/{run_id}").status_code == 404


def test_analyze_validation_errors(tmp_path: Path):
    client = _client(tmp_path)
    bad_ner = client.post("/api/analyze", json={"text": "test", "ner_backend": "gpt"})
    assert bad_ner.status_code == 400
    assert "Invalid ner_backend" in bad_ner.get_json()["error"]

    bad_ranker = client.post("/api/analyze", json={"text": "test", "ranker": "random"})
    assert bad_ranker.status_code == 400
    assert "Invalid ranker" in bad_ranker.get_json()["error"]


def test_analyze_file_upload(tmp_path: Path):
    client = _client(tmp_path)
    content = b"OpenSSL 1.0.1f server banner detected heartbeat\n"
    resp = client.post(
        "/api/analyze/file",
        data={
            "file": (io.BytesIO(content), "syslog_sample.log"),
            "ner_backend": "auto",
            "ranker": "auto",
        },
        content_type="multipart/form-data",
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["source_name"] == "syslog_sample.log"
    assert "run_id" in data
    cves = [c["cve_id"] for c in data["findings"][0]["candidate_cves"]]
    assert "CVE-2014-0160" in cves

    missing = client.post("/api/analyze/file", data={}, content_type="multipart/form-data")
    assert missing.status_code == 400


def test_kb_endpoints_and_filters(tmp_path: Path):
    client = _client(tmp_path)

    meta = client.get("/api/kb/meta")
    assert meta.status_code == 200
    assert meta.get_json()["available"] is True

    prods = client.get("/api/kb/products?q=apache")
    assert prods.status_code == 200
    prod_ids = [p["product_id"] for p in prods.get_json()["products"]]
    assert "apache_http_server" in prod_ids

    cves = client.get("/api/kb/cves?product_id=apache_http_server")
    assert cves.status_code == 200
    cve_ids = [c["cve_id"] for c in cves.get_json()["cves"]]
    assert "CVE-2021-41773" in cve_ids

    detail = client.get("/api/kb/cves/CVE-2021-41773")
    assert detail.status_code == 200
    assert detail.get_json()["cve"]["product_id"] == "apache_http_server"

    not_found = client.get("/api/kb/cves/CVE-9999-99999")
    assert not_found.status_code == 404


def test_eval_endpoints(tmp_path: Path):
    client = _client(tmp_path)
    latest = client.get("/api/eval")
    assert latest.status_code == 200
    assert "metrics" in latest.get_json()

    rerun = client.post("/api/eval/run", json={"ablation": True})
    assert rerun.status_code == 200
    body = rerun.get_json()
    assert "real_validation" in body["metrics"]
    assert "ablations_real" in body


def test_degraded_health_when_kb_missing(tmp_path: Path):
    empty_data = tmp_path / "empty_data"
    empty_data.mkdir()
    client = _client(tmp_path, data_dir=empty_data)

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.get_json()["status"] == "degraded"
    assert health.get_json()["kb"]["available"] is False

    kb_meta = client.get("/api/kb/meta")
    assert kb_meta.status_code == 503

    # Analysis still runs transparently without inventing CVEs
    res = client.post("/api/analyze", json={"text": "Apache/2.4.49 configured", "save": False})
    assert res.status_code == 200
    body = res.get_json()
    assert body["findings"][0]["candidate_cves"] == []
    assert any("Vulnerability intelligence unavailable" in w for w in body["warnings"])
