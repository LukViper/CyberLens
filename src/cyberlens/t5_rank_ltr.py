from __future__ import annotations

import json
import pickle
from functools import lru_cache
from pathlib import Path

from cyberlens.kb import KnowledgeBase
from cyberlens.schema import EventType, NormalizedEvent
from cyberlens.t2_ner import extract_entities
from cyberlens.t3_slots import extract_product_version_slots
from cyberlens.t4_link import link_products
from cyberlens.t5_rank import BM25, evidence_allows_cve, _tok

MODEL_VERSION = "t5-ltr-logistic-v0.1"
FEATURE_NAMES = (
    "bm25",
    "version_ok",
    "version_bad",
    "version_unknown",
    "link_score",
    "has_observed_version",
    "event_conf",
    "cvss_norm",
    "priv_esc_prior",
)


def _model_path(data_dir: Path | None = None) -> Path:
    root = data_dir or Path(__file__).resolve().parents[2] / "data"
    return root / "models" / "t5_ltr.pkl"


def model_available(data_dir: Path | None = None) -> bool:
    return _model_path(data_dir).exists()


def _load_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def _feature_row(
    bm25: float,
    compat: bool | None,
    link_score: float,
    has_ver: float,
    event_conf: float,
    cvss: float | None,
    priv_prior: float,
) -> list[float]:
    return [
        bm25,
        1.0 if compat is True else 0.0,
        1.0 if compat is False else 0.0,
        1.0 if compat is None else 0.0,
        link_score,
        has_ver,
        event_conf,
        (cvss or 0.0) / 10.0,
        priv_prior,
    ]


def build_training_rows(data_dir: Path | None = None) -> tuple[list[list[float]], list[int]]:
    root = data_dir or Path(__file__).resolve().parents[2] / "data"
    kb = KnowledgeBase(root)
    rows: list[dict] = []
    for name in ("d4_ranking.jsonl",):
        rows.extend(_load_jsonl(root / "datasets" / name))
    rows = [r for r in rows if r.get("split") in (None, "train", "dev") and r.get("source") != "real"]

    X: list[list[float]] = []
    y: list[int] = []
    for r in rows:
        text = r["text"]
        ents = extract_product_version_slots(text, extract_entities(text))
        links = link_products(text, ents, kb)
        event = NormalizedEvent(
            event_id="train",
            raw_text=text,
            event_type=EventType(r.get("event_type", "UNRESOLVED")),
            event_type_confidence=0.8,
            entities=ents,
            product_links=links,
        )
        gold = set(r.get("relevant_cves", []))
        pairs = _pairs_for_event(event, kb, skip_version_gate=False)
        for cve_id, feats in pairs:
            X.append(feats)
            y.append(1 if cve_id in gold else 0)
    return X, y


def _pairs_for_event(
    event: NormalizedEvent,
    kb: KnowledgeBase,
    skip_version_gate: bool,
) -> list[tuple[str, list[float]]]:
    links = [p for p in event.product_links if p.product_id and p.status.value != "unresolved"]
    if not links:
        return []
    link_score_by_product = {p.product_id: p.score for p in links if p.product_id}
    version_by_product: dict[str, str] = {}
    for link in links:
        if link.product_id and link.version:
            if link.identity.value == "Observed" or link.product_id not in version_by_product:
                version_by_product[link.product_id] = link.version

    pool = []
    seen: set[str] = set()
    for link in links:
        assert link.product_id
        for cve in kb.cves_for_product(link.product_id):
            if cve.cve_id in seen:
                continue
            seen.add(cve.cve_id)
            pool.append(cve)
    if not pool:
        return []

    query = _tok(event.raw_text + " " + event.event_type.value)
    docs = [_tok(c.description + " " + c.product_id + " " + (c.cwe or "")) for c in pool]
    bm25 = BM25(docs)
    out: list[tuple[str, list[float]]] = []
    for i, cve in enumerate(pool):
        observed = version_by_product.get(cve.product_id)
        keep, compat = evidence_allows_cve(
            event, cve, observed, skip_version_gate=skip_version_gate
        )
        if not keep:
            continue
        ir = bm25.score(query, docs[i])
        priv = (
            1.0
            if event.event_type == EventType.PRIVILEGE_ESCALATION
            and cve.product_id in {"sudo", "polkit", "linux_kernel"}
            else 0.0
        )
        feats = _feature_row(
            ir,
            compat,
            link_score_by_product.get(cve.product_id, 0.0),
            1.0 if observed else 0.0,
            event.event_type_confidence,
            cve.cvss,
            priv,
        )
        out.append((cve.cve_id, feats))
    return out


def train_ltr(data_dir: Path | None = None) -> dict:
    try:
        from sklearn.linear_model import LogisticRegression
        from sklearn.preprocessing import StandardScaler
    except ImportError as exc:
        raise RuntimeError("Install optional ML deps: pip install -e '.[ml]'") from exc

    X, y = build_training_rows(data_dir)
    if not X:
        raise RuntimeError("No T5 training rows from d4 train/dev split")
    scaler = StandardScaler()
    Xs = scaler.fit_transform(X)
    clf = LogisticRegression(max_iter=500, class_weight="balanced")
    clf.fit(Xs, y)
    bundle = {"scaler": scaler, "clf": clf, "features": FEATURE_NAMES}
    path = _model_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as f:
        pickle.dump(bundle, f)
    _load_bundle_cached.cache_clear()
    pos = sum(y)
    return {
        "n_samples": len(y),
        "n_positive": pos,
        "model_path": str(path),
        "features": list(FEATURE_NAMES),
    }


@lru_cache(maxsize=4)
def _load_bundle_cached(path_str: str, mtime_ns: int):
    with Path(path_str).open("rb") as f:
        return pickle.load(f)


def score_features(feats: list[float], data_dir: Path | None = None) -> float:
    path = _model_path(data_dir)
    bundle = _load_bundle_cached(str(path), path.stat().st_mtime_ns)
    Xs = bundle["scaler"].transform([feats])
    return float(bundle["clf"].predict_proba(Xs)[0][1])
