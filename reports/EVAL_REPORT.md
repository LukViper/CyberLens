# CyberLens Evaluation Report

**Generated:** 2026-12-26  
**KB version:** `2026-08-18-closed-set-v2`  
**Regenerate:** `cyberlens eval --ablation` → `reports/eval_latest.json`

---

## 1. Task definitions (T1–T6)

| Task | Method | Metric |
| --- | --- | --- |
| T1 Normalization | Keyword cues + TF–IDF linear | Accuracy, Macro-F1 |
| T2 NER | Regex/gazetteer **(default)**; optional domain-tokenized CRF (`cyberlens train t2`) | Span P/R/F1 |
| T3 Product/version slots | Adjacent version patterns | Version recall, pair F1 |
| T4 Entity linking | Closed alias dictionary | Accuracy, Top-3, MRR |
| T5 CVE ranking | Version filter + BM25; optional LTR (`cyberlens train t5`) | P@1, R@3, nDCG@3, useful-candidate rate |
| T6 Explanation | Slot templates | Auto + human D5 faithfulness |

CVE IDs are restricted to `data/cve_store.json` (26 records, 22 products).

---

## 2. Corpora

| Corpus | D1 | D2 | D3 | D4 | D5 | Role |
| --- | --- | --- | --- | --- | --- | --- |
| Template test | 42 | 35 | 15 | 9 | 40 | Held-out template seed |
| Real validation | 43 | 40 | 28 | 20 | 21 | Independently curated syslog/auth/banners |

Real validation lives in `data/datasets/real/` with `source=real`, `split=validation`. It is **never** used for T1/CRF/LTR training.

Annotation rules: `data/ANNOTATION_GUIDE.md`.

---

## 3. Results — real validation (primary honest metric)

| Task | Metric | Value |
| --- | --- | --- |
| T1 | Accuracy / Macro-F1 | 0.907 / 0.871 |
| T2 (regex, default) | Span P / R / F1 | 0.832 / 0.967 / **0.894** |
| T2 (CRF, domain-tokenized + silver) | Span P / R / F1 | 0.804 / 0.891 / **0.845** |
| T3 (default regex NER) | Version recall / pair F1 | **1.000** / **0.879** |
| T4 | Accuracy / Top-3 / MRR | **1.000** / **1.000** / **1.000** |
| T5 | P@1 / R@3 / nDCG@3 | **1.000** / **1.000** / **1.000** |
| T5 | Useful candidate rate | **1.000** |
| T6 | Auto faithful rate | **1.000** |
| T6 | Human D5 agreement | **1.000** (n=21) |

**Takeaway:** Domain-aware tokenization (`t2-crf-v0.2`) enabled the CRF to learn all 10 BIO entity classes (`software`, `version`, `process`, `os`, `ip`, `port`, `username`, `file`, `domain`, `timestamp`), lifting CRF span F1 on real validation from **0.703 → 0.845**. Regex/gazetteer NER (**0.894**) still leads slightly on unseen phrasing and remains the default for `auto` inference.

---

## 3b. T5 ranker comparison (real validation)

After training LTR (`cyberlens train t5`), `cyberlens eval` reports `T5_ranker_compare_real`:

| Ranker | P@1 | R@3 | nDCG@3 |
| --- | --- | --- | --- |
| BM25 | 1.000 | 1.000 | 1.000 |
| LTR | 1.000 | 1.000 | 1.000 |
| auto | 1.000 | 1.000 | 1.000 |

On this small closed set both rankers tie; LTR is available for richer D4 training corpora.

---

## 3c. Post-MVP deliverables

| Feature | Command / path |
| --- | --- |
| Learning-to-rank T5 | `cyberlens train t5`, `src/cyberlens/t5_rank_ltr.py` |
| Analyst web UI | `cyberlens serve`, `src/cyberlens/webapp.py` |
| NVD sync (closed products) | `python scripts/sync_nvd_cves.py` |
| Domain-tokenized CRF + silver labels | enabled by default in `cyberlens train t2` |
| Real corpus validator | `python scripts/generate_datasets.py --validate-real` |

---

## 4. Results — template test (secondary)

| Task | Metric | Value |
| --- | --- | --- |
| T1 | Accuracy / Macro-F1 | 0.905 / 0.885 |
| T2 | Span F1 | 1.000 |
| T3 | Version recall / pair F1 | 1.000 / 1.000 |
| T4 | Accuracy / MRR | 1.000 / 1.000 |
| T5 | P@1 / R@3 / nDCG@3 | 0.889 / 1.000 / 0.959 |

Template test scores are higher partly because gold was generated from the same rule family as the baselines.

---

## 5. Ablation summary (real validation)

| Profile | T5 P@1 | T5 useful-candidate rate | T4 accuracy |
| --- | --- | --- | --- |
| baseline | 1.000 | 1.000 | 1.000 |
| no_t1 | 1.000 | 1.000 | 1.000 |
| **no_linking** | **0.000** | **0.000** | 0.107 |
| **no_version_gate** | **0.950** | 1.000 | 1.000 |
| regex_ner | 1.000 | 1.000 | 1.000 |
| crf_ner | 1.000 | 1.000 | 1.000 |

**Linking is necessary:** without T4, no CVE candidates are retrieved (`no_linking` → 0% useful rate).

**Version gate matters:** removing version filtering drops T5 P@1 from **1.000 → 0.950** (nDCG@3 **1.000 → 0.969**) due to incompatible-version rank swaps.

---

## 6. Error taxonomy (real validation)

| Bucket | Count |
| --- | --- |
| linguistic_t1 | 4 |
| linguistic_t2 | 16 |

Most errors are NER span mismatches on diverse phrasing; linking and ranking errors are zero on this closed-set slice when NER+linking succeed.

Full JSON: `reports/error_taxonomy.json`.

---

## 7. System guarantees verified

- No CVE hallucination (KB guard + tests)
- Candidate vs confirmed vs insufficient finding status
- Observed / Inferred / Unresolved product identity
- Failure messages: event unresolved, entity extraction incomplete, product unresolved, KB unavailable, unable to establish finding
- Offline inference with accurate reproducibility metadata (`input_sha256`, model/KB versions)

---

## 8. Limitations (honest)

1. **Closed product set** (22 products) and **small CVE snapshot** (26 curated IDs; expandable via `scripts/sync_nvd_cves.py`)—not open-world NVD.
2. **Real validation** is curated but not multi-annotator; no formal IAA.
3. **CRF** (`t2-crf-v0.2`) trained on template D2 with regex silver augmentation reaches 0.845 F1 on real validation—close to regex (0.894), though still limited by small training diversity.
4. **LTR** is a lightweight logistic baseline—not a neural ranker; ties BM25 on current validation size.
5. **Processed_datasets/** CSVs are IDS features, not text—unused for NLP.

---

## 9. Commands

```bash
pip install -e ".[dev,ml,web]"
python scripts/build_real_validation.py --build-real
cyberlens train t2
cyberlens train t5
cyberlens eval --ablation
cyberlens analyze data/samples/sample_syslog.txt --html report.html
cyberlens serve --port 8080
pytest -q
```
