# Decisions and History

Git history is thin: seven commits by one author, `LukViper`, on a single branch. Most early work arrived in one commit, so its internal order comes from design documents.

## Evolution

```mermaid
flowchart LR
    A["v1.0 platform concept"] --> B["Development Grill review"]
    B --> C["NLP refinement, v2.0 docs"]
    C --> D["MVP contract and T1-T6"]
    D --> E["Detection and correlation"]
    E --> F["AIT-LDS evaluation"]
    F --> G["Device health utility"]
```

1. **v1.0 concept.** A cybersecurity analysis platform with graph reasoning and ATT&CK. The v1.0 documents are not in the repository and are known only through later reviews.
2. **Review.** `CyberLens_Development_Grill.docx` judged the design over-scoped and asked for one wedge, labeled data, and a closed product set.
3. **Reframing.** `CyberLens_NLP_Refinement.docx` recast CyberLens as a domain NLP project for course 23CSE471. The v2.0 design documents followed.
4. **MVP.** `MVP_CONTRACT.md` locked the scope. `Updated task.md`, dated 2026-08-28, declares the MVP and post-MVP items complete.
5. **Detection.** Attack rules and correlation were already in the first code commit. Host, DNS, baseline, and Sigma detection followed.
6. **Benchmarking.** AIT-LDS scoring, a frozen rule set, and an AMiner comparison.
7. **Device health.** A separate utility, then a browser dashboard, then a Tkinter dashboard, judging by file modification times on 2026-12-29.

The August 2026 README already describes a CLI that was not committed until December. Development between those dates is not recorded in Git.

## Technical decisions

| Decision | Evidence | Recorded reason |
| --- | --- | --- |
| Narrow syslog/auth wedge | `MVP_CONTRACT.md` | The full platform was too broad to build well (Grill R1). |
| Closed product set with alias table | `data/products.json`, `src/cyberlens/t4_link.py` | Open CPE matching is error-prone (Grill R3). |
| CVE IDs only from the local KB | `kb.known_cve`, `System_rules.md` CVE1 | Prevent hallucinated CVEs. |
| Observed / Inferred / Unresolved identity | `IdentityStatus` | Logs rarely name product and version, so inference must be labeled (Grill R4). |
| Ordinal confidence from rule gates | `confidence_for` | Uncalibrated scores are meaningless (Grill R7). |
| Template explanations | `src/cyberlens/t6_explain.py` | Faithfulness over fluency (`Development_workflow.md` 2.5). |
| Offline inference | `analyze_text` | Reproducibility and offline operation (`Development_workflow.md` 2.4). |
| Regex NER stays default | `reports/EVAL_REPORT.md` | Regex scored higher than CRF. |
| LTR default when trained | `rank_cves` | Not recorded. The report notes a tie with BM25. |
| JSON files for the KB | `src/cyberlens/kb.py` | Not recorded. The Grill suggested SQLite or Postgres. |
| Product name alone cannot yield a CVE | `evidence_allows_cve` | Stated in the docstring; no further rationale. |
| CVE-2018-15473 is version-gated only | `6722484` | "failed logins do not show the server is enumerable." |
| Fit baseline on rule-clean, pre-cutoff lines | `f8a937f` | Keep attack contamination out of the fit set. |
| Behavioural HTTP scan detection | `66bdfbc` | Docstring says behaviour replaces user-agent and path names; no further rationale. |
| Freeze rules before holdout | Tag `ait-frozen-eval` | Freeze rules before the wardbeck holdout run. |
| Compare on identical v2.0 test lines | `48f5aac` | Score both detectors on the same lines. |
| Mask secrets for display, keep raw JSON | `src/cyberlens/redact.py`, `System_rules.md` DATA1 | Preserve original evidence. |
| Device utility isolated from NLP | `src/cyberlens/utility/__init__.py` | So UpdateGuard can import it without changing either product. |
| Desktop app calls Python directly | `DashboardSession` docstring | Stated without a reason. |

No document explains why attack detection or device health was added.

## Rejected or deferred approaches

- ATT&CK mapping, evidence graphs, open-world CPE, microservices, and LLM CVE prediction (`MVP_CONTRACT.md`).
- Transformer and BiLSTM production models and multi-annotator agreement (`Updated task.md`).
- Free-form behaviour-to-CVE matching as a primary claim (`system_specification.md` 5.3). The code does use a small hardcoded cue table.
- Scan detection by scanner user agent or sensitive path (replaced in `66bdfbc`).
- A runner fixed to one AIT scenario (generalized in `66bdfbc`).
- IDS feature CSVs in `Processed_datasets/`, described as unsuitable for NLP in `reports/EVAL_REPORT.md`.

## Drift from the original design

- `System_rules.md` ID1 makes NLP the primary claim. Later work centers on rule-based detection and device diagnosis.
- The Grill deferred multi-source temporal correlation. It is now implemented.
- The device assistant sends reports to an LLM, outside the security pipeline.
- `Updated task.md` still says "Project complete".

## Outstanding debt

See [KNOWN_ISSUES_AND_ROADMAP.md](KNOWN_ISSUES_AND_ROADMAP.md). The Grill's open questions on retention, the tool's own threat model, and rollback after a bad NVD sync remain unanswered in code.
