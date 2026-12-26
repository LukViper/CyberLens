# CYBERLENS

## System Specification Document

**Document Type:** System Specification  
**Version:** 2.0  
**System Classification:** Domain NLP for Cybersecurity Text (Security Log Understanding)  
**Primary Discipline:** Natural Language Processing  
**Supporting Discipline:** Structured Vulnerability Intelligence (CPE / CVE)

---

# 1. NLP Thesis (Defendable Core)

CyberLens is an **NLP system for security log understanding**.

Its scientific and engineering claim is:

> Heterogeneous security evidence is largely **linguistic and semi-structured text**. CyberLens advances domain NLP methods that transform that text into normalized security semantics, extract cybersecurity entities, and link product mentions to canonical platform identities — so that vulnerability intelligence can be applied **only after** language understanding succeeds.

CyberLens is **not** primarily a CVE search engine with NLP decoration.

The vulnerability knowledge base is a **downstream consumer** of NLP outputs. If NLP fails, CyberLens must fail transparently rather than invent vulnerabilities.

---

# 2. Research Problem

Security systems describe similar events in incompatible language:

```text
"An account failed to log on"
"Failed password for admin from 192.168.1.10"
"authentication failed"
"invalid credentials"
```

This creates core **NLP problems**:

1. **Cross-format semantic normalization** — different surface forms, same security meaning.
2. **Domain named entity recognition** — IPs, users, processes, software, versions, files, domains.
3. **Product mention understanding** — software names are ambiguous, abbreviated, and noisy.
4. **Entity linking** — map product mentions to canonical identities (CPE / product inventory).
5. **Evidence-conditioned ranking** — score vulnerability candidates using textual and contextual evidence.
6. **Faithful explanation generation** — produce analyst-readable text that does not introduce unsupported facts.

CVE retrieval without these language tasks is incomplete and scientifically weak as an NLP project.

---

# 3. Primary NLP Tasks

CyberLens defines six primary tasks. These are the contributions that must be measured.

| ID | NLP Task | Formal Framing | Primary Metric |
| --- | --- | --- | --- |
| T1 | Security Event Normalization | Multi-class / multi-label text classification over canonical event types | Accuracy, Macro-F1 |
| T2 | Cybersecurity NER | Sequence labeling over domain entity types | Span Precision / Recall / F1 |
| T3 | Product & Version Extraction | Mention detection + slot filling | Exact / partial match F1 |
| T4 | Product Entity Linking | Link mentions → canonical product / CPE | Accuracy, Top-k, MRR |
| T5 | Evidence-Conditioned Ranking | Rank CVE candidates given extracted context | Precision@k, Recall@k, nDCG |
| T6 | Faithful Explanation Generation | Constrained NLG / template filling | Faithfulness, unsupported-claim rate |

Supporting engineering (parsers, local CVE store, UI) exists to enable and demonstrate these tasks — not to replace them.

---

# 4. System Objective

CyberLens shall:

1. Treat security logs and evidence as **language input**.
2. Learn or rule-assist a mapping from heterogeneous phrasing to canonical security semantics.
3. Extract cybersecurity entities with measurable confidence.
4. Resolve product mentions through NLP entity linking (with CPE as the link target vocabulary).
5. Use structured vulnerability intelligence only after linguistic grounding.
6. Rank candidates using evidence strength.
7. Generate explanations that are traceable to extracted spans and knowledge-base records.
8. Operate core analysis offline.

---

# 5. Scope

## 5.1 In Scope (NLP-first)

* Security text / log ingestion for a defined corpus.
* Format-aware preprocessing that preserves raw text spans.
* Security event semantic normalization (T1).
* Cybersecurity NER (T2).
* Product / version extraction (T3).
* Product entity linking to CPE / canonical products (T4).
* Local CVE candidate retrieval conditioned on linked entities (supports T5).
* Evidence-conditioned candidate ranking (T5).
* Faithful explanation generation (T6).
* Confidence reporting for NLP decisions.
* Offline analysis and reproducibility metadata (model + KB versions).

## 5.2 Explicitly Secondary (Supporting Infrastructure)

These are required for a working system but are **not** the NLP contribution:

* CVE / CPE / CWE / CVSS storage and sync.
* Basic report UI / CLI.
* File upload plumbing.

## 5.3 Out of Scope (v2 MVP / Thesis Scope)

* Autonomous exploitation or remediation.
* Full SIEM replacement.
* Guaranteed zero false positives / negatives.
* Open-world product linking across all software ever published.
* Behaviour↔CVE free-form semantic matching as a primary claim.
* ATT&CK mapping as a required MVP deliverable.
* Microservice decomposition as a research goal.
* Generative CVE invention by LLMs.

---

# 6. User Roles

## 6.1 Level-1 SOC Analyst (Application User)

* Upload evidence.
* Review normalized events, entities, and findings.
* Inspect evidence spans supporting NLP decisions.
* Export reports.

## 6.2 NLP / Research User (Primary Academic Stakeholder)

* Build and version labeled datasets.
* Train / evaluate normalization, NER, linking, ranking models.
* Run baselines and ablations.
* Compare rule-based, classical ML, and neural approaches.

## 6.3 Security Administrator

* Manage local knowledge-base snapshots.
* Configure ingestion sources.
* Manage model artifacts.

---

# 7. Functional Requirements (NLP-Centred)

## FR-NLP-01 — Raw Text Preservation

The system shall retain original evidence text and character/token offsets for every extraction.

---

## FR-NLP-02 — Event Normalization (T1)

The system shall map heterogeneous event phrasing into a controlled vocabulary of security event types when supported by evidence.

---

## FR-NLP-03 — Domain NER (T2)

The system shall extract at least:

* IP address
* Port
* Username
* Process
* Software / product
* Version
* Operating system
* File
* Domain
* Timestamp (when present as text)

---

## FR-NLP-04 — Product / Version Slots (T3)

The system shall identify product mentions and associated version strings when present.

---

## FR-NLP-05 — Entity Linking (T4)

The system shall attempt to link product mentions to canonical product identities / CPE entries from a local vocabulary.

Ambiguous mentions must retain multiple candidates rather than forcing a single link.

---

## FR-NLP-06 — Evidence-Conditioned Retrieval & Ranking (T5)

Given linked products / versions and normalized context, the system shall retrieve and rank CVE candidates from the local knowledge base.

Ranking must use NLP-derived evidence features; it must not select arbitrary CVEs.

---

## FR-NLP-07 — Confidence for Probabilistic Outputs

Every probabilistic NLP decision shall expose confidence or an ordinal reliability category.

---

## FR-NLP-08 — Faithful Explanation (T6)

Explanations shall be generated from structured slots and cited evidence spans. They shall not introduce facts absent from evidence or the knowledge base.

---

## FR-NLP-09 — Candidate vs Confirmed

The system shall distinguish linguistically supported **candidates** from **confirmed** findings requiring stronger evidence gates.

---

## FR-SYS-01 — Offline Core Path

Core NLP inference and local KB lookup shall function without continuous Internet access.

---

## FR-SYS-02 — Reproducibility Metadata

Analyses shall record input hash, model versions, rule versions, KB version/date, and outputs.

---

# 8. Non-Functional Requirements

## NFR-01 — Measurability

Every primary NLP task (T1–T6) must have a dataset split, baseline, and reported metric.

---

## NFR-02 — Modularity of NLP Components

Normalization, NER, linking, ranking, and explanation components should be independently evaluable and replaceable.

---

## NFR-03 — Hybrid-Friendly Design

The architecture must allow:

* rule / pattern baselines
* classical sequence models
* transformer-based models

without changing the canonical schema.

---

## NFR-04 — Explainability / Traceability

Major decisions must point to evidence spans or KB record IDs.

---

## NFR-05 — Failure Transparency

NLP or KB failure must yield explicit incomplete states, never fabricated CVEs.

---

# 9. Canonical Linguistic Output Model

NLP stages emit structured objects with provenance:

```text
NormalizedEvent
├── event_id
├── raw_text
├── event_type                # T1 label
├── event_type_confidence
├── entities[]                # T2/T3
│    ├── type
│    ├── text
│    ├── start_offset
│    ├── end_offset
│    └── confidence
├── product_links[]           # T4
│    ├── mention_id
│    ├── candidate_cpe / product_id
│    ├── score
│    └── status (linked|ambiguous|unresolved)
└── model_versions
```

Vulnerability findings are **derived objects**, not raw NLP labels:

```text
Finding
├── finding_id
├── support_events[]
├── linked_products[]
├── candidate_cves[]          # ranked (T5)
├── selected_candidate?
├── confidence
├── evidence_spans[]
├── explanation               # T6
└── kb_version
```

---

# 10. NLP Pipeline Specification

```text
Raw Security Text
   ↓
Cleaning / segmentation (preserve offsets)
   ↓
Tokenization
   ↓
T1 Event Normalization
   ↓
T2 Domain NER
   ↓
T3 Product / Version slot completion
   ↓
T4 Entity Linking (canonical product / CPE)
   ↓
Context assembly (structured security representation)
   ↓
T5 Evidence-conditioned CVE ranking
   ↓
T6 Faithful explanation generation
   ↓
Analyst-facing finding
```

Implementation may mix rules, statistical models, and neural models per stage. Each stage remains a measurable NLP unit.

---

# 11. Dataset Specification (Required for Defense)

CyberLens must maintain labeled datasets:

### D1 — Normalization Corpus

Text spans / log lines → canonical `event_type`.

### D2 — NER Corpus

Token/span annotations for domain entity types.

### D3 — Product Linking Corpus

Product mentions → gold canonical product / CPE (including ambiguous cases).

### D4 — Ranking Corpus

Evidence contexts → graded or binary relevant CVE IDs.

### D5 — Explanation Faithfulness Set

Generated explanations annotated for unsupported claims.

Minimum viable research set for defense:

* ≥ 200 labeled normalization examples
* ≥ 200 NER-annotated messages/events
* ≥ 100 product-link examples (including hard negatives / aliases)
* ≥ 50 ranking cases with gold CVE relevance

Exact sizes should grow with project maturity; reporting train/dev/test splits is mandatory.

---

# 12. Baselines (Mandatory)

To defend CyberLens as NLP work, each task needs baselines, for example:

| Task | Baseline examples |
| --- | --- |
| T1 | Keyword / regex rules; linear TF-IDF classifier |
| T2 | Regex gazetteers; CRF; spaCy / BiLSTM-CRF |
| T3 | Pattern extractors for version strings |
| T4 | Exact string match; fuzzy match; alias dictionary |
| T5 | BM25 over CVE text; version-filter only |
| T6 | Slot templates (no free-form LLM) |

Proposed neural methods must beat or meaningfully analyze trade-offs against these baselines.

---

# 13. Knowledge Sources (Downstream of NLP)

Structured sources support linking and ranking **after** language understanding:

* **CPE** — link target vocabulary for products/platforms.
* **CVE** — candidate vulnerability records.
* **CWE / CVSS** — enrichment attributes.
* **ATT&CK** — optional post-MVP behavioural enrichment.

Knowledge sync may use the Internet periodically; inference remains offline-first.

---

# 14. Confidence Architecture

Confidence is an NLP reliability signal, separate from CVE severity.

Components may include:

```text
Normalization confidence
NER span confidence
Version extraction confidence
Linking confidence
Ranking score separation
Evidence completeness
Contradiction / ambiguity flags
```

Interface categories:

```text
High | Medium | Low | Insufficient evidence
```

Numeric scores, if shown, must be accompanied by evaluation/calibration notes in research reporting.

---

# 15. Output Specification

Findings must expose NLP provenance:

```text
================================================
CYBERLENS FINDING
================================================
Normalized event type: AUTHENTICATION_FAILURE (0.93)
Evidence span: "Failed password for admin from 192.168.1.10"
Entities: user=admin, src_ip=192.168.1.10, process=sshd
Product link: OpenSSH 8.2 → cpe:... (ambiguous candidates listed if any)
Candidate CVEs: ranked list with scores
Confidence: MEDIUM
Explanation: template filled only from above slots + KB fields
KB / model versions: ...
================================================
```

---

# 16. Security Boundary

CyberLens performs:

```text
UNDERSTAND → NORMALIZE → LINK → RANK → EXPLAIN
```

It does not:

```text
EXPLOIT → MODIFY → DESTROY
```

Analysts remain responsible for operational action.

---

# 17. Evaluation Specification

CyberLens must be defended with **task-wise NLP evaluation**, not a single marketing accuracy number.

### Required reports

* T1 Macro-F1 vs baselines
* T2 entity-type F1 and overall micro/macro F1
* T3 product/version extraction F1
* T4 linking accuracy / Top-k / ambiguity handling rate
* T5 Precision@k / Recall@k / nDCG
* T6 unsupported-claim rate / evidence coverage
* End-to-end: useful candidate rate with human adjudication on a held-out set
* Error analysis: normalization errors vs linking errors vs KB misses

### System metrics (secondary)

* Latency, memory, offline operation, failure recovery

---

# 18. Minimum Viable NLP Product

MVP proves the NLP thesis on a narrow wedge:

```text
1. One primary log family (e.g., Linux auth / syslog) + optional second format
2. Labeled datasets D1–D4 (minimum sizes)
3. T1 normalization model/rules + baseline
4. T2/T3 entity extraction + baseline
5. T4 curated alias linking to CPE for a closed product set
6. Local CVE lookup + T5 ranking baseline + improved ranker
7. T6 template explanations with evidence offsets
8. CLI or minimal UI to inspect spans, links, and rankings
9. Evaluation report with ablations
```

Deferred until after NLP proof:

* ATT&CK enrichment
* Graph reasoning
* Broad open-world CPE search
* Heavy microservice architecture
* Polished SIEM-style dashboard

---

# 19. Acceptance Criteria (NLP Defense)

CyberLens is acceptably “NLP-based” when:

1. Primary claims are stated as NLP tasks T1–T6 with metrics.
2. Labeled data and splits exist and are described.
3. Baselines are implemented and reported.
4. Improvements are attributed to specific NLP components via ablation.
5. Product linking is evaluated as entity linking, not only as database join success.
6. Explanations are measured for faithfulness.
7. The system can show span-level provenance for extractions.
8. CVE outputs are impossible without NLP-derived (or explicitly ruled) product/context evidence.
9. Failures are explicit when language understanding is insufficient.
10. Offline inference with versioned models/KB is demonstrated.

---

# 20. Final System Definition

> **CyberLens is an offline-first cybersecurity NLP system that normalizes heterogeneous security language, extracts domain entities, links product mentions to canonical platform identities, and only then ranks evidence-grounded vulnerability candidates — producing faithful, span-traceable explanations for Level-1 analysis.**

Core value proposition:

```text
Security Text
     ↓
Understand (NLP)
     ↓
Normalize (NLP)
     ↓
Extract (NLP)
     ↓
Link (NLP + CPE vocabulary)
     ↓
Rank (NLP-conditioned retrieval)
     ↓
Explain (faithful NLG)
```

Not:

```text
Log → LLM → random CVE
```

and not:

```text
Log → CVE database search with cosmetic NLP
```
