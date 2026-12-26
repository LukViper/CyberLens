# CyberLens — NLP Architecture

**Document type:** Architecture (NLP correspondence)  
**Version:** 2.0  
**Course alignment:** 23CSE471 Natural Language Processing (CO1–CO5)  
**Related docs:** `system_specification.md` · `System_rules.md` · `Development_workflow.md`

---

## 1. Architectural claim

CyberLens is an **offline-first NLP pipeline** over security logs and related evidence.

Language understanding is the core of the system. Structured vulnerability data (CPE / CVE / CWE / CVSS) is a **downstream vocabulary and knowledge store**. It is not the identity of the architecture.

```text
Security text
      ↓
Understand  (tokenization, linguistic features)
      ↓
Normalize   (T1 text classification)
      ↓
Extract     (T2 NER, T3 slot filling)
      ↓
Link        (T4 entity linking → CPE)
      ↓
Rank        (T5 evidence-conditioned IR / LTR)
      ↓
Explain     (T6 faithful / constrained NLG)
```

If NLP fails, the system reports an incomplete state. It does not invent CVE identifiers.

---

## 2. End-to-end architecture

```text
┌─────────────────────────────────────────────────────────────────┐
│                    Analyst / NLP researcher                     │
└──────────────────────────────┬──────────────────────────────────┘
                               ▼
┌─────────────────────────────────────────────────────────────────┐
│  A. Ingestion & span retention                                  │
│     Raw logs / files / pasted evidence  →  immutable raw_text   │
└──────────────────────────────┬──────────────────────────────────┘
                               ▼
┌─────────────────────────────────────────────────────────────────┐
│  B. Linguistic preprocessing                                    │
│     Segmentation · tokenization · offset map · light cleaning   │
└──────────────────────────────┬──────────────────────────────────┘
                               ▼
┌─────────────────────────────────────────────────────────────────┐
│  C. NLP core (measurable tasks)                                 │
│     T1 Normalization → T2 NER → T3 Product/version slots        │
│                     → T4 Entity linking (CPE vocabulary)        │
└──────────────────────────────┬──────────────────────────────────┘
                               ▼
┌─────────────────────────────────────────────────────────────────┐
│  D. Knowledge layer (downstream of NLP)                         │
│     Local CPE · CVE · CWE · CVSS snapshots (versioned)          │
└──────────────────────────────┬──────────────────────────────────┘
                               ▼
┌─────────────────────────────────────────────────────────────────┐
│  E. T5 Evidence-conditioned ranking                             │
│     Candidates retrieved from KB using linked products/versions │
└──────────────────────────────┬──────────────────────────────────┘
                               ▼
┌─────────────────────────────────────────────────────────────────┐
│  F. T6 Faithful explanation                                     │
│     Template / constrained NLG over filled slots + span cites   │
└──────────────────────────────┬──────────────────────────────────┘
                               ▼
┌─────────────────────────────────────────────────────────────────┐
│  G. Presentation & evaluation                                   │
│     CLI / minimal UI · span highlighting · eval harness         │
└─────────────────────────────────────────────────────────────────┘
```

---

## 3. Layer-by-layer NLP correspondence

| Architecture layer | What it does in CyberLens | Corresponding NLP concept | Typical methods | 23CSE471 |
| --- | --- | --- | --- | --- |
| A. Ingestion | Keep original evidence and character offsets | Corpus construction; provenance | Immutable raw text, document IDs | CO3 (data as linguistic evidence) |
| B. Preprocessing | Split messages, tokenize, preserve spans | Segmentation, tokenization, morphological cues (token shape) | Whitespace/regex tokenizers; later domain tokenizers | CO1, CO3 |
| T1 Normalization | Map heterogeneous phrasing to a canonical event type | **Text classification**; paraphrase / lexical semantics | Keyword rules → TF–IDF + linear model → classifier | CO1, CO3, CO4, CO5 |
| T2 NER | Label IPs, users, processes, software, files, domains, timestamps | **Named Entity Recognition**; sequence labeling | Gazetteers → CRF / BiLSTM-CRF → token classifier | CO1, CO3, CO4, CO5 |
| T3 Slots | Bind product mentions to version strings | **Information extraction / slot filling**; argument structure | Version regex + mention patterns; supervised IE | CO1, CO3, CO5 |
| T4 Linking | Resolve `httpd` / `Apache HTTP Server` to a canonical product / CPE | **Entity linking / word-sense disambiguation** | Alias dictionary + fuzzy match → learned linker | CO1, CO2, CO3, CO5 |
| KB store | Hold CPE/CVE records used as link targets and documents | Controlled vocabulary; document collection for IR | Local versioned snapshot (offline) | Supporting (not the NLP thesis) |
| T5 Ranking | Order CVE candidates given extracted linguistic context | **Information retrieval / learning-to-rank** | Version filter + BM25 → feature / neural re-ranker | CO1, CO2, CO4, CO5 |
| T6 Explanation | Produce analyst text that does not add facts | **Constrained NLG**; faithful summarization analogue | Slot templates; optional wording polish over filled slots only | CO1, CO3, CO5 |
| Confidence | Reliability of linguistic decisions, separate from CVSS | Calibration / ordinal certainty | Rule gates first; calibrated scores later | CO2, CO4 |
| Eval harness | Train/dev/test, baselines, ablations, error taxonomy | Experimental NLP methodology | P/R/F1, Macro-F1, MRR, nDCG, unsupported-claim rate | CO1, CO4, CO5 |

---

## 4. NLP task architecture (T1–T6)

These six boxes **are** the architecture of the intelligence engine.

| ID | Component | Formal NLP problem | Input | Output | Primary metric |
| --- | --- | --- | --- | --- | --- |
| **T1** | Event normalization | Multi-class (or multi-label) classification | Tokenized log text | `event_type` + confidence | Accuracy, Macro-F1 |
| **T2** | Cybersecurity NER | Sequence labeling (BIO/BILOU) | Token sequence | Typed spans + offsets | Span P/R/F1 |
| **T3** | Product / version extraction | Mention detection + slot filling | NER spans + local context | `(product, version?)` slots | Exact / partial F1 |
| **T4** | Product entity linking | Candidate generation + ranking | Product mention + context | Canonical product / CPE (or ambiguous set) | Accuracy, Top-k, MRR |
| **T5** | Evidence-conditioned ranking | IR / learning-to-rank | Linked entities + normalized event | Ranked CVE list | P@k, R@k, nDCG |
| **T6** | Faithful explanation | Constrained NLG / template filling | Structured finding + evidence spans | Analyst paragraph | Unsupported-claim rate |

### Probabilistic view (CO4)

```text
T1   ŷ_event  = argmax  P(event_type | text)
T2   ŷ_tags   = argmax  P(y₁…yₙ | x₁…xₙ)
T4   ĉ_cpe    = argmax  P(cpe | mention, context)
T5   score    ∝         P(relevant | evidence, cve)
T6   text     =         Generate(slots, spans)   with no extra facts
```

---

## 5. Data flow with linguistic objects

Every stage writes **structured linguistic objects**, not only database rows.

```text
raw_text + offsets
        ↓
tokens[]
        ↓
NormalizedEvent
  ├── event_type                  # T1
  ├── event_type_confidence
  ├── entities[]                  # T2 / T3
  │     type, text, start, end, confidence
  └── product_links[]             # T4
        mention_id, candidate_cpe, score, status
        status ∈ {linked, ambiguous, unresolved}
        identity ∈ {Observed, Inferred, Unresolved}
        ↓
Finding
  ├── candidate_cves[]            # T5 ranked
  ├── explanation                 # T6
  ├── evidence_spans[]
  └── model_versions + kb_version
```

Span offsets are mandatory so that explanations and evaluations can point back to the original language.

---

## 6. Hybrid method stack (how layers are implemented)

Architecture is **hybrid on purpose**. Rules are baselines and extractors for regular forms; statistical models carry the NLP claim.

```text
Regular structure (IPs, ports, versions)
        → regex / gazetteers
Lexical / semantic variation (paraphrase of events)
        → TF–IDF / linear / neural classifiers   (T1)
Sequence structure (entity spans)
        → CRF / BiLSTM-CRF / token classifiers   (T2)
Name variation (aliases)
        → dictionary + fuzzy + learned linker    (T4)
Document relevance (CVE text vs evidence)
        → BM25 then learning-to-rank             (T5)
Surface wording of findings
        → templates (required); LLM polish only over filled slots
```

**Forbidden path (not an architectural option):**

```text
Log  →  unconstrained LLM  →  CVE identifier
```

---

## 7. Correspondence to 23CSE471 course outcomes

| CO | Syllabus intent | Where it lives in this architecture |
| --- | --- | --- |
| **CO1** | Models, methods, algorithms for common NLP tasks | T1 classification, T2 sequence labeling, T3 IE, T4 linking, T5 IR/LTR, T6 NLG |
| **CO2** | Mathematical / statistical models | TF–IDF vector space, CRF potentials, BM25 scoring, rank scores, confidence |
| **CO3** | Linguistic phenomena and features | Paraphrase across vendors; named entities; product–version argument structure; aliasing / WSD; faithfulness |
| **CO4** | Develop probabilistic models | Explicit `P(event\|text)`, `P(y\|x)`, `P(cpe\|mention)`, `P(rel\|e,cve)` estimated from labeled data |
| **CO5** | Apply learning models to NLP tasks | Same task *families* as the syllabus examples: classify (sentiment analogue), sequence label (spelling/POS analogue), align/generate (MT analogue), condense faithfully (summarization analogue), retrieve/rank (IR) |

Syllabus examples (sentiment, MT, summarization, spell checking) are **task families**. CyberLens applies those families to security language; it does not claim to be a general MT or sentiment product.

---

## 8. Knowledge-base architecture (supporting, not NLP core)

```text
                 Local versioned snapshot
                          │
         ┌────────────────┼────────────────┐
         ▼                ▼                ▼
      CPE store       CVE store        CWE / CVSS
   (link vocabulary)  (IR documents)   (enrichment)
```

| Resource | NLP role |
| --- | --- |
| CPE | **Entity-linking target vocabulary** for products/platforms |
| CVE | **Document collection** to retrieve and rank given linguistic context |
| CWE / CVSS | Attributes copied into explanations after ranking; not extracted from logs as free-form facts |
| ATT&CK | Optional post-MVP enrichment; not required in the NLP MVP architecture |

Internet may be used to **synchronize** snapshots. Inference and lookup stay offline.

---

## 9. Worked trace (architecture in one example)

**Raw text**

```text
Aug 11 13:21 sshd[1245]: Failed password for admin from 192.168.1.10 port 55231
```

| Layer | NLP operation | Result |
| --- | --- | --- |
| B | Tokenize + offsets | tokens with character spans |
| T1 | Classify paraphrase of “failed password” | `AUTHENTICATION_FAILURE` |
| T2 | Sequence labeling | `process=sshd`, `user=admin`, `src_ip=192.168.1.10`, `port=55231` |
| T3 | Slot filling | product/version only if evidenced in this or linked context |
| T4 | Entity linking | e.g. OpenSSH → CPE candidates; keep ambiguity if unresolved |
| T5 | IR / rank | local CVEs filtered by linked product/version, then ranked |
| T6 | Constrained NLG | template cites the spans above; no extra CVE or version invented |

---

## 10. Component replaceability

NLP modules are independently replaceable **because they are independently evaluable**.

```text
Tokenizer          ⇄  Normalization model (T1)
                   ⇄  NER model (T2)
                   ⇄  Slot extractor (T3)
                   ⇄  Linker (T4)
                   ⇄  Ranker (T5)
                   ⇄  Explainer (T6)
```

The **canonical schema** (NormalizedEvent / Finding) is the contract between components. UI, file upload, and KB storage can change without changing the NLP thesis.

MVP deployment is **one process / one library pipeline / one CLI (or minimal UI)**. Microservice split is not an architectural goal for the NLP project.

---

## 11. Evaluation architecture

Evaluation is part of the system, not an afterthought.

```text
Gold datasets D1–D5
        ↓
Baselines (rules, TF–IDF, CRF, BM25, templates)
        ↓
Proposed models
        ↓
Task metrics + ablations
        ↓
Error taxonomy
  linguistic (T1/T2) | linking (T4) | KB miss | ranking (T5) | unfaithful NLG (T6)
```

| Dataset | Maps to |
| --- | --- |
| D1 log → event_type | T1 |
| D2 span annotations | T2 |
| D3 mention → CPE | T4 |
| D4 context → relevant CVEs | T5 |
| D5 explanation faithfulness | T6 |

---

## 12. What is *not* in the NLP architecture (MVP)

These may exist later as product features; they are **not** required to defend the NLP design:

* Autonomous response, exploitation, or remediation
* Full SIEM replacement
* Open-world linking across all software
* Evidence-graph reasoning as the core engine
* Behaviour ↔ CVE free-form semantic matching as the primary claim
* ATT&CK as a required pipeline stage
* Unconstrained generative CVE prediction

---

## 13. One-sentence architecture definition

> **CyberLens architecture is a span-preserving NLP pipeline (classify, label, fill slots, link, rank, explain) whose only interface to vulnerability intelligence is the structured linguistic output of those stages.**
