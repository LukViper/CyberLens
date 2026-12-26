from __future__ import annotations

import json
import math
from collections import defaultdict
from pathlib import Path

from cyberlens.kb import KnowledgeBase
from cyberlens.options import PipelineOptions
from cyberlens.schema import EventType, Finding, NormalizedEvent
from cyberlens.t1_normalize import normalize_event, seed_classifier
from cyberlens.t2_ner import extract_entities
from cyberlens.t3_slots import extract_product_version_slots, product_version_pairs
from cyberlens.t4_link import link_products
from cyberlens.t5_rank import rank_cves
from cyberlens.t6_explain import (
    attach_explanation,
    confidence_for,
    finding_status,
    unsupported_claims,
)


def _data_dir(override: Path | None) -> Path:
    return override or Path(__file__).resolve().parents[2] / "data"


def _load_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def _split(rows: list[dict], name: str) -> list[dict]:
    tagged = [r for r in rows if r.get("split") == name]
    if tagged:
        return tagged
    if name == "train":
        return [r for r in rows if r.get("split") != "validation"]
    if name == "test":
        untagged = [r for r in rows if "split" not in r]
        return untagged if untagged else tagged
    return tagged


def _prf(pred: set[tuple], gold: set[tuple]) -> dict[str, float]:
    if not pred and not gold:
        return {"precision": 1.0, "recall": 1.0, "f1": 1.0}
    tp = len(pred & gold)
    p = tp / len(pred) if pred else 0.0
    r = tp / len(gold) if gold else 0.0
    f1 = 2 * p * r / (p + r) if (p + r) else 0.0
    return {"precision": round(p, 3), "recall": round(r, 3), "f1": round(f1, 3)}


def _ndcg(ranked: list[str], gold: set[str], k: int = 3) -> float:
    rels = [1.0 if x in gold else 0.0 for x in ranked[:k]]
    dcg = sum(rel / math.log2(i + 2) for i, rel in enumerate(rels))
    ideal_n = min(k, len(gold))
    idcg = sum(1.0 / math.log2(i + 2) for i in range(ideal_n))
    return round(dcg / idcg, 3) if idcg else 0.0


def _seed_t1_from_template(root: Path) -> None:
    d1 = _load_jsonl(root / "datasets" / "d1_normalization.jsonl")
    train = _split(d1, "train")
    if train:
        seed_classifier(
            [r["text"] for r in train],
            [EventType(r["event_type"]) for r in train],
        )


def _t1_metrics(rows: list[dict]) -> dict:
    if not rows:
        return {"n": 0, "accuracy": 0.0, "macro_f1": 0.0}
    labels = sorted({r["event_type"] for r in rows})
    cm: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    correct = 0
    for r in rows:
        pred, _ = normalize_event(r["text"])
        gold = r["event_type"]
        cm[gold][pred.value] += 1
        if pred.value == gold:
            correct += 1
    f1s = []
    for lab in labels:
        tp = cm[lab][lab]
        fp = sum(cm[o][lab] for o in labels if o != lab)
        fn = sum(cm[lab][o] for o in labels if o != lab)
        p = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1s.append(2 * p * rec / (p + rec) if (p + rec) else 0.0)
    return {
        "n": len(rows),
        "accuracy": round(correct / len(rows), 3),
        "macro_f1": round(sum(f1s) / len(f1s), 3) if f1s else 0.0,
    }


def _t2_metrics(rows: list[dict], ner_backend: str, data_dir: Path) -> dict:
    pred_exact: set[tuple] = set()
    gold_exact: set[tuple] = set()
    pred_soft: set[tuple] = set()
    gold_soft: set[tuple] = set()
    for r in rows:
        ents = extract_product_version_slots(
            r["text"], extract_entities(r["text"], backend=ner_backend, data_dir=data_dir)
        )
        for e in ents:
            pred_exact.add((r["text"], e.type, e.start, e.end))
            pred_soft.add((r["text"], e.type, e.text.lower()))
        for g in r.get("entities", []):
            if "start" in g and "end" in g:
                gold_exact.add((r["text"], g["type"], g["start"], g["end"]))
            gold_soft.add((r["text"], g["type"], g["text"].lower()))
    span = _prf(pred_exact, gold_exact) if gold_exact else _prf(pred_soft, gold_soft)
    return {"n": len(rows), "ner_backend": ner_backend, "span_exact": span, "type_text": _prf(pred_soft, gold_soft)}


def _t3_t4_t5_t6(
    d2_rows: list[dict],
    d3_rows: list[dict],
    d4_rows: list[dict],
    d5_rows: list[dict],
    kb: KnowledgeBase,
    ner_backend: str,
    data_dir: Path,
    options: PipelineOptions | None = None,
) -> dict:
    opts = options or PipelineOptions(ner_backend=ner_backend)
    ranker = opts.ranker
    data = data_dir
    pred_pairs: set[tuple] = set()
    gold_pairs: set[tuple] = set()
    for r in d2_rows:
        ents = extract_product_version_slots(
            r["text"], extract_entities(r["text"], backend=ner_backend, data_dir=data_dir)
        )
        for name, ver in product_version_pairs(ents):
            if ver:
                pred_pairs.add((r["text"], name.lower(), ver.lower()))
        pv = r.get("product_version")
        if isinstance(pv, list):
            for name, ver in pv:
                if ver:
                    gold_pairs.add((r["text"], name.lower(), str(ver).lower()))

    t3_ok = t3_n = 0
    for r in d3_rows:
        ents = extract_product_version_slots(
            r["text"], extract_entities(r["text"], backend=ner_backend, data_dir=data_dir)
        )
        gold_ver = r.get("version")
        if gold_ver:
            t3_n += 1
            if gold_ver in {e.text for e in ents if e.type == "version"}:
                t3_ok += 1

    ok = topk = 0
    rr_sum = 0.0
    for r in d3_rows:
        ents = extract_product_version_slots(
            r["text"], extract_entities(r["text"], backend=ner_backend, data_dir=data_dir)
        )
        links = [] if opts.skip_linking else link_products(r["text"], ents, kb)
        gold = r.get("product_id")
        ranked = [p.product_id for p in links if p.product_id]
        if gold is None:
            if not ranked:
                ok += 1
                topk += 1
                rr_sum += 1.0
        elif gold in ranked:
            rank = ranked.index(gold) + 1
            rr_sum += 1.0 / rank
            if rank == 1:
                ok += 1
                topk += 1
            elif rank <= 3:
                topk += 1

    p_at_1 = r_hits = useful = 0
    ndcgs: list[float] = []
    for r in d4_rows:
        ents = extract_product_version_slots(
            r["text"], extract_entities(r["text"], backend=ner_backend, data_dir=data_dir)
        )
        links = [] if opts.skip_linking else link_products(r["text"], ents, kb)
        etype = EventType.UNRESOLVED if opts.skip_t1 else EventType(r.get("event_type", "UNRESOLVED"))
        event = NormalizedEvent(
            event_id="eval",
            raw_text=r["text"],
            event_type=etype,
            event_type_confidence=1.0,
            entities=ents,
            product_links=links,
        )
        ranked_ids = [
            c.cve_id
            for c in rank_cves(
                event,
                kb,
                skip_version_gate=opts.skip_version_gate,
                ranker=ranker,
                data_dir=data,
            )
            if kb.known_cve(c.cve_id)
        ]
        gold = set(r.get("relevant_cves", []))
        if ranked_ids and ranked_ids[0] in gold:
            p_at_1 += 1
        if gold & set(ranked_ids[:3]):
            r_hits += 1
        if gold and ranked_ids and (gold & set(ranked_ids[:3])):
            useful += 1
        ndcgs.append(_ndcg(ranked_ids, gold, 3))

    auto_faithful = human_ok = human_n = 0
    t6_n = 0
    for r in d5_rows:
        ents = extract_product_version_slots(
            r["text"], extract_entities(r["text"], backend=ner_backend, data_dir=data_dir)
        )
        links = [] if opts.skip_linking else link_products(r["text"], ents, kb)
        event = NormalizedEvent(
            event_id="eval",
            raw_text=r["text"],
            event_type=EventType(r.get("event_type", "SOFTWARE_BANNER")),
            event_type_confidence=1.0,
            entities=ents,
            product_links=links,
        )
        ranked = [
            c
            for c in rank_cves(
                event,
                kb,
                skip_version_gate=opts.skip_version_gate,
                ranker=ranker,
                data_dir=data,
            )
            if kb.known_cve(c.cve_id)
        ]
        finding = Finding(
            finding_id="eval",
            event_id="eval",
            candidate_cves=ranked,
            selected_candidate=ranked[0].cve_id if ranked else None,
            confidence=confidence_for(event, ranked),
            explanation="",
            evidence_spans=[],
            kb_version=kb.version,
            model_versions={},
            status=finding_status(confidence_for(event, ranked), len(ranked)),
        )
        finding = attach_explanation(event, finding)
        allowed = {c.cve_id.upper() for c in ranked}
        bad = unsupported_claims(finding.explanation, allowed, set())
        t6_n += 1
        if not bad:
            auto_faithful += 1
        if "faithful" in r:
            human_n += 1
            gold_unsup = {u.upper() for u in r.get("unsupported", [])}
            pred_bad = set(bad) | {
                u for u in gold_unsup if u in finding.explanation.upper()
            }
            if r["faithful"] and not bad and not pred_bad:
                human_ok += 1
            elif not r["faithful"] and (bad or pred_bad):
                human_ok += 1

    n4 = len(d4_rows) or 1
    return {
        "T3_slots": {
            "n": t3_n or len(d2_rows),
            "version_recall": round(t3_ok / t3_n, 3) if t3_n else None,
            "pair_f1": _prf(pred_pairs, gold_pairs) if gold_pairs else {},
        },
        "T4_linking": {
            "n": len(d3_rows),
            "accuracy": round(ok / len(d3_rows), 3) if d3_rows else 0.0,
            "top3": round(topk / len(d3_rows), 3) if d3_rows else 0.0,
            "mrr": round(rr_sum / len(d3_rows), 3) if d3_rows else 0.0,
        },
        "T5_ranking": {
            "n": len(d4_rows),
            "precision_at_1": round(p_at_1 / n4, 3),
            "recall_at_3": round(r_hits / n4, 3),
            "ndcg_at_3": round(sum(ndcgs) / len(ndcgs), 3) if ndcgs else 0.0,
            "useful_candidate_rate": round(useful / n4, 3),
        },
        "T6_explanation": {
            "n": t6_n,
            "auto_faithful_rate": round(auto_faithful / t6_n, 3) if t6_n else 0.0,
            "unsupported_claim_rate": round(1 - auto_faithful / t6_n, 3) if t6_n else 0.0,
            "human_d5": {
                "n": human_n,
                "agreement_rate": round(human_ok / human_n, 3) if human_n else None,
            },
        },
    }


def _error_taxonomy(
    d1: list[dict],
    d2: list[dict],
    d3: list[dict],
    d4: list[dict],
    kb: KnowledgeBase,
    data_dir: Path,
    ner_backend: str = "auto",
    ranker: str = "auto",
) -> dict[str, int]:
    counts: dict[str, int] = defaultdict(int)
    for r in d1:
        pred, _ = normalize_event(r["text"])
        if pred.value != r["event_type"]:
            counts["linguistic_t1"] += 1
    for r in d2:
        ents = extract_product_version_slots(
            r["text"], extract_entities(r["text"], backend=ner_backend, data_dir=data_dir)
        )
        pred = {(e.type, e.start, e.end) for e in ents}
        gold = {(g["type"], g["start"], g["end"]) for g in r.get("entities", []) if "start" in g}
        if pred != gold:
            counts["linguistic_t2"] += 1
    for r in d3:
        ents = extract_product_version_slots(
            r["text"], extract_entities(r["text"], backend=ner_backend, data_dir=data_dir)
        )
        links = link_products(r["text"], ents, kb)
        ranked = [p.product_id for p in links if p.product_id]
        gold = r.get("product_id")
        if gold is None and ranked:
            counts["linking_false_positive"] += 1
        elif gold and (not ranked or ranked[0] != gold):
            counts["linking"] += 1
    for r in d4:
        ents = extract_product_version_slots(
            r["text"], extract_entities(r["text"], backend=ner_backend, data_dir=data_dir)
        )
        links = link_products(r["text"], ents, kb)
        gold = set(r.get("relevant_cves", []))
        if not gold:
            continue
        if not any(p.product_id for p in links):
            counts["linking"] += 1
            continue
        event = NormalizedEvent(
            event_id="eval",
            raw_text=r["text"],
            event_type=EventType(r.get("event_type", "UNRESOLVED")),
            event_type_confidence=1.0,
            entities=ents,
            product_links=links,
        )
        ranked = [
            c.cve_id
            for c in rank_cves(event, kb, ranker=ranker, data_dir=data_dir)
            if kb.known_cve(c.cve_id)
        ]
        if not ranked:
            counts["kb_miss"] += 1
        elif ranked[0] not in gold:
            counts["ranking"] += 1
    return dict(counts)


def _corpus_metrics(
    root: Path,
    kb: KnowledgeBase,
    d1: list[dict],
    d2: list[dict],
    d3: list[dict],
    d4: list[dict],
    d5: list[dict],
    ner_backend: str = "auto",
    options: PipelineOptions | None = None,
) -> dict:
    _seed_t1_from_template(root)
    out = {
        "T1_normalization": _t1_metrics(d1),
        "T2_ner": _t2_metrics(d2, ner_backend, root),
    }
    out.update(_t3_t4_t5_t6(d2, d3, d4, d5, kb, ner_backend, root, options))
    return out


def _t5_ranker_compare(
    root: Path,
    kb: KnowledgeBase,
    d1: list[dict],
    d2: list[dict],
    d3: list[dict],
    d4: list[dict],
    d5: list[dict],
    ltr_ok: bool,
) -> dict:
    out: dict = {
        "bm25": _corpus_metrics(
            root, kb, d1, d2, d3, d4, d5, options=PipelineOptions(ranker="bm25")
        )["T5_ranking"],
    }
    if ltr_ok:
        out["ltr"] = _corpus_metrics(
            root, kb, d1, d2, d3, d4, d5, options=PipelineOptions(ranker="ltr")
        )["T5_ranking"]
        out["auto"] = _corpus_metrics(
            root, kb, d1, d2, d3, d4, d5, options=PipelineOptions(ranker="auto")
        )["T5_ranking"]
    else:
        out["ltr"] = {"note": "train with: cyberlens train t5"}
    return out


def run_eval(data_dir: Path | None = None, ablation: bool = False) -> dict:
    root = _data_dir(data_dir)
    kb = KnowledgeBase(root)

    tpl_d1 = _split(_load_jsonl(root / "datasets" / "d1_normalization.jsonl"), "test")
    tpl_d2 = _split(_load_jsonl(root / "datasets" / "d2_ner.jsonl"), "test")
    tpl_d3 = _split(_load_jsonl(root / "datasets" / "d3_linking.jsonl"), "test")
    tpl_d4 = _split(_load_jsonl(root / "datasets" / "d4_ranking.jsonl"), "test")
    tpl_d5 = _load_jsonl(root / "datasets" / "d5_faithfulness.jsonl")

    real_d1 = _load_jsonl(root / "datasets" / "real" / "d1_normalization.jsonl")
    real_d2 = _load_jsonl(root / "datasets" / "real" / "d2_ner.jsonl")
    real_d3 = _load_jsonl(root / "datasets" / "real" / "d3_linking.jsonl")
    real_d4 = _load_jsonl(root / "datasets" / "real" / "d4_ranking.jsonl")
    real_d5 = _load_jsonl(root / "datasets" / "real" / "d5_faithfulness.jsonl")

    from cyberlens.t2_ner_crf import model_available
    from cyberlens.t5_rank_ltr import model_available as ltr_available

    crf_ok = model_available(root)
    ltr_ok = ltr_available(root)
    t2_compare = {
        "regex": _t2_metrics(real_d2 or tpl_d2, "regex", root),
        "crf": _t2_metrics(real_d2 or tpl_d2, "crf", root) if crf_ok else {"note": "train with: cyberlens train t2"},
    }

    report: dict = {
        "kb_version": kb.version,
        "splits": {
            "template_test": {
                "d1": len(tpl_d1),
                "d2": len(tpl_d2),
                "d3": len(tpl_d3),
                "d4": len(tpl_d4),
            },
            "real_validation": {
                "d1": len(real_d1),
                "d2": len(real_d2),
                "d3": len(real_d3),
                "d4": len(real_d4),
                "d5": len(real_d5),
            },
        },
        "metrics": {
            "template_test": _corpus_metrics(root, kb, tpl_d1, tpl_d2, tpl_d3, tpl_d4, tpl_d5),
            "real_validation": _corpus_metrics(root, kb, real_d1, real_d2, real_d3, real_d4, real_d5),
        },
        "T2_backend_compare_real": t2_compare,
        "T5_ranker_compare_real": _t5_ranker_compare(
            root, kb, real_d1, real_d2, real_d3, real_d4, real_d5, ltr_ok
        ),
        "error_taxonomy_real": _error_taxonomy(
            real_d1, real_d2, real_d3, real_d4, kb, root, ranker="auto"
        ),
        "note": "T1 fit on template train only. Real validation is reported separately.",
    }

    if ablation:
        base_opts = [
            ("baseline", PipelineOptions()),
            ("no_t1", PipelineOptions(skip_t1=True)),
            ("no_linking", PipelineOptions(skip_linking=True)),
            ("no_version_gate", PipelineOptions(skip_version_gate=True)),
            ("regex_ner", PipelineOptions(ner_backend="regex")),
        ]
        if crf_ok:
            base_opts.append(("crf_ner", PipelineOptions(ner_backend="crf")))
        ablations = {}
        for name, opts in base_opts:
            ablations[name] = _corpus_metrics(
                root, kb, real_d1, real_d2, real_d3, real_d4, real_d5,
                ner_backend=opts.ner_backend if opts.ner_backend != "auto" else "auto",
                options=opts,
            )
        report["ablations_real"] = ablations

    reports_dir = root.parent / "reports"
    reports_dir.mkdir(exist_ok=True)
    (reports_dir / "eval_latest.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    tax = report["error_taxonomy_real"]
    (reports_dir / "error_taxonomy.json").write_text(json.dumps(tax, indent=2), encoding="utf-8")
    return report
