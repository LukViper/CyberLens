from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

from cyberlens.schema import AnalysisResult

_SCHEMA = """
CREATE TABLE IF NOT EXISTS analysis_runs (
    run_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    source_name TEXT NOT NULL,
    input_sha256 TEXT NOT NULL,
    kb_version TEXT NOT NULL,
    ner_backend TEXT NOT NULL,
    ranker TEXT NOT NULL,
    event_count INTEGER NOT NULL,
    finding_count INTEGER NOT NULL,
    cve_count INTEGER NOT NULL,
    warning_count INTEGER NOT NULL,
    raw_text TEXT NOT NULL,
    result_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_runs_created_at ON analysis_runs(created_at DESC);
"""


class RunStore:
    """SQLite audit store for immutable raw evidence and analysis results."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def save_run(
        self,
        raw_text: str,
        result: AnalysisResult,
        *,
        source_name: str = "api",
        ner_backend: str = "auto",
        ranker: str = "auto",
    ) -> dict:
        run_id = uuid.uuid4().hex[:12]
        created_at = datetime.now(timezone.utc).isoformat()
        payload = result.to_dict()
        cve_ids = {
            c.cve_id
            for f in result.findings
            for c in f.candidate_cves
        }
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO analysis_runs (
                    run_id, created_at, source_name, input_sha256, kb_version,
                    ner_backend, ranker, event_count, finding_count, cve_count,
                    warning_count, raw_text, result_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    created_at,
                    source_name,
                    result.input_sha256,
                    result.kb_version,
                    ner_backend,
                    ranker,
                    len(result.events),
                    len(result.findings),
                    len(cve_ids),
                    len(result.warnings),
                    raw_text,
                    json.dumps(payload),
                ),
            )
        return {
            "run_id": run_id,
            "created_at": created_at,
            "source_name": source_name,
            "input_sha256": result.input_sha256,
            "kb_version": result.kb_version,
            "ner_backend": ner_backend,
            "ranker": ranker,
            "event_count": len(result.events),
            "finding_count": len(result.findings),
            "cve_count": len(cve_ids),
            "warning_count": len(result.warnings),
        }

    def list_runs(self, *, limit: int = 50, offset: int = 0) -> list[dict]:
        limit = max(1, min(limit, 200))
        offset = max(0, offset)
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT run_id, created_at, source_name, input_sha256, kb_version,
                       ner_backend, ranker, event_count, finding_count, cve_count,
                       warning_count
                FROM analysis_runs
                ORDER BY created_at DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_run(self, run_id: str) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM analysis_runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        if row is None:
            return None
        data = dict(row)
        data["result"] = json.loads(data.pop("result_json"))
        return data

    def delete_run(self, run_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM analysis_runs WHERE run_id = ?", (run_id,))
        return cur.rowcount > 0

    def count(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS n FROM analysis_runs").fetchone()
        return int(row["n"]) if row else 0
