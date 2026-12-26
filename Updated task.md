# Updated task

**Date:** 2026-08-28  
**Status:** **Project complete** (MVP + post-MVP deliverables below)  
**Evaluation report:** [`reports/EVAL_REPORT.md`](reports/EVAL_REPORT.md)

---

## Completed (MVP)

| Item | Deliverable |
| --- | --- |
| Annotation guide | [`data/ANNOTATION_GUIDE.md`](data/ANNOTATION_GUIDE.md) |
| Real validation corpora | [`data/datasets/real/`](data/datasets/real/) (43/40/28/20/21 rows) |
| Dataset builder/validator | [`scripts/build_real_validation.py`](scripts/build_real_validation.py) |
| T2 CRF baseline | [`src/cyberlens/t2_ner_crf.py`](src/cyberlens/t2_ner_crf.py), `cyberlens train t2` |
| Dual-corpus eval + ablations | `cyberlens eval --ablation` → `reports/eval_latest.json` |
| Error taxonomy | `reports/error_taxonomy.json` |
| Failure rule compliance | KB unavailable, entity extraction incomplete warnings |
| Human D5 | `faithful` / `unsupported` gold on real d5 |
| Tests | `pytest -q` |

---

## Completed (post-MVP)

| Item | Deliverable |
| --- | --- |
| T5 learning-to-rank | [`src/cyberlens/t5_rank_ltr.py`](src/cyberlens/t5_rank_ltr.py), `cyberlens train t5` |
| BM25 vs LTR eval compare | `T5_ranker_compare_real` in eval report |
| Analyst web UI | [`src/cyberlens/webapp.py`](src/cyberlens/webapp.py), `cyberlens serve` |
| NVD KB sync | [`scripts/sync_nvd_cves.py`](scripts/sync_nvd_cves.py) |
| CRF silver labels | Regex augmentation in `train_crf(silver=True)` |
| Real corpus validator hook | `python scripts/generate_datasets.py --validate-real` |

---

## Explicitly out of scope

- Transformer / BiLSTM production models
- Multi-annotator corpus + inter-annotator agreement
- ATT&CK enrichment, knowledge graphs, open-world CPE

---

## Workflow phase checklist

| Phase | Status |
| --- | --- |
| 0 Wedge | Done — `MVP_CONTRACT.md` |
| 1 Datasets + guide | Done |
| 2 Schema | Done |
| 3 Baselines | Done — regex + TF–IDF + BM25 + templates + CRF |
| 4 NLP improvements | Done — CRF baseline + silver augmentation; regex default |
| 5 Local KB | Done — 22 products, curated CVE snapshot + NVD sync tool |
| 6 Ranking integration | Done — BM25 + optional LTR |
| 7 Faithful explanation | Done |
| 8 Eval + ablations | Done |
| 9 CLI / HTML demo | Done — CLI + web UI |

---

## How to run

```bash
source .venv/bin/activate
pip install -e ".[dev,ml,web]"
python scripts/build_real_validation.py --build-real
cyberlens train t2
cyberlens train t5
cyberlens eval --ablation
cyberlens analyze data/samples/sample_syslog.txt --html report.html
cyberlens serve --port 8080
python scripts/sync_nvd_cves.py   # optional; requires network + NVD API
pytest -q
```

---

## Honest metrics (real validation)

See [`reports/EVAL_REPORT.md`](reports/EVAL_REPORT.md). Highlights:

- T1 Macro-F1 **0.871**
- T2 span F1 **0.894** (regex default) vs **0.845** (domain-tokenized CRF with silver labels)
- T3 version recall **1.000**, pair F1 **0.879**
- T4 accuracy **1.000**, MRR **1.000**
- T5 P@1 **1.000** (BM25 and LTR on closed validation set)
- T6 human D5 agreement **1.000** (n=21)
