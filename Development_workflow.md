# CYBERLENS

## Core Development Workflow & Design Document

**Document Type:** Core Development Workflow & Design  
**Version:** 2.0  
**System:** CyberLens  
**Primary Domain:** Natural Language Processing for Cybersecurity Text  
**Secondary Domain:** Evidence-grounded vulnerability intelligence  
**Goal:** A defendable NLP project with a working analytical demonstration

---

## 1. Purpose

CyberLens processes heterogeneous cybersecurity text (system logs, application logs, authentication events, process/network messages, and manual evidence) using NLP to determine:

1. What the text means in canonical security terms (normalization).
2. Which entities are mentioned (NER / slot extraction).
3. Which software/products/versions are referenced (mention understanding).
4. Which canonical product identities / CPE entries those mentions link to (entity linking).
5. Which CVE candidates are relevant given that linguistic context (evidence-conditioned ranking).
6. How to explain the conclusion without inventing facts (faithful NLG).

The system is an **NLP analytical assistant**, not an autonomous response mechanism and not a CVE search box.

---

## 2. Design Philosophy

### 2.1 NLP First, Knowledge Second

Language understanding creates the interface to structured vulnerability data.

```text
Security Text
   ↓
NLP understanding
   ↓
Canonical entities / links
   ↓
KB retrieval & ranking
   ↓
Faithful explanation
```

---

### 2.2 Measurable Tasks Over Vague Intelligence

Every major component maps to a task (T1–T6) with data, baseline, metric, and error analysis.

---

### 2.3 Hybrid Methods Are a Feature

Defensible NLP projects show:

* strong rule/classical baselines
* neural improvements where justified
* ablations that isolate gains

CyberLens should not skip baselines.

---

### 2.4 Offline-First Inference

Models and KB snapshots run locally. Internet may sync datasets/KB periodically.

---

### 2.5 Faithfulness Over Fluency

Explanations must be correct and span-grounded. Fluent but unsupported text is a defect.

---

# 3. High-Level Architecture

```text
                 ┌──────────────────────────┐
                 │   Analyst / Researcher   │
                 └────────────┬─────────────┘
                              ▼
                 ┌──────────────────────────┐
                 │ Ingestion & Span Retain  │
                 └────────────┬─────────────┘
                              ▼
                 ┌──────────────────────────┐
                 │ Preprocess / Tokenize    │
                 └────────────┬─────────────┘
                              ▼
                 ┌──────────────────────────┐
                 │ T1 Normalization Model   │
                 └────────────┬─────────────┘
                              ▼
                 ┌──────────────────────────┐
                 │ T2/T3 NER + Slots        │
                 └────────────┬─────────────┘
                              ▼
                 ┌──────────────────────────┐
                 │ T4 Entity Linking (CPE)  │
                 └────────────┬─────────────┘
                              ▼
                 ┌──────────────────────────┐
                 │ Local Vulnerability KB   │
                 │ (CVE/CWE/CVSS store)     │
                 └────────────┬─────────────┘
                              ▼
                 ┌──────────────────────────┐
                 │ T5 Evidence Ranking      │
                 └────────────┬─────────────┘
                              ▼
                 ┌──────────────────────────┐
                 │ T6 Faithful Explanation  │
                 └────────────┬─────────────┘
                              ▼
                 ┌──────────────────────────┐
                 │ CLI / Minimal UI + Eval  │
                 └──────────────────────────┘
```

---

# 4. NLP Development Workflow

## Phase 0 — Project Wedge (Mandatory)

Before broad engineering, lock:

1. **Primary corpus:** e.g., Linux auth/syslog (+ optional second format).
2. **Closed product set:** 20–50 products with aliases for linking.
3. **Canonical event taxonomy:** small controlled label set for T1.
4. **Non-goals:** ATT&CK, graph reasoning, microservices, open-world CPE.

Deliverable: one-page MVP contract.

---

## Phase 1 — Dataset Construction (Research Critical Path)

Build labeled sets:

| Dataset | Content | Use |
| --- | --- | --- |
| D1 | log text → event_type | T1 |
| D2 | span annotations | T2 |
| D3 | mention → product/CPE | T4 |
| D4 | context → relevant CVEs | T5 |
| D5 | explanation faithfulness labels | T6 |

Practice:

* Keep raw text immutable.
* Store offsets.
* Document annotation guidelines.
* Create train/dev/test splits before model tuning.

---

## Phase 2 — Canonical Schema

Implement a typed schema for:

* raw evidence
* normalized events
* entities with offsets
* link candidates
* ranked CVEs
* explanations
* model/KB versions

This schema is the contract between NLP stages.

---

## Phase 3 — Baselines First

Implement simple systems:

```text
T1: keyword/rules + TF-IDF classifier
T2: regex/gazetteer + CRF
T3: version regex patterns
T4: alias dictionary + fuzzy match
T5: version filter + BM25
T6: slot templates
```

Record metrics. These numbers are the defense baseline.

---

## Phase 4 — NLP Model Improvements

Upgrade stages where baselines fail:

* Classical ML / linear models
* Sequence models (CRF, BiLSTM-CRF)
* Domain-adapted transformers where data supports them
* Learning-to-rank or re-ranking for T5

Do not introduce a large generative model as the core CVE predictor.

---

## Phase 5 — Local Knowledge Layer

Load versioned CPE/CVE data needed by the closed product set (expand later).

KB engineering supports NLP linking/ranking; it is not the thesis.

---

## Phase 6 — Correlation & Ranking Integration

Connect:

```text
Extracted / linked entities
        ↕
Normalized event context
        ↕
CVE candidates
        ↕
Evidence scores
```

MVP correlation features:

* product match
* version compatibility
* normalization confidence
* linking confidence

Defer free-form behaviour↔CVE semantic similarity until precision is credible.

---

## Phase 7 — Faithful Explanation

Generate analyst text from structured slots + cited spans.

Optional LLM polishing may rewrite wording only over already filled slots. It may not add CVEs, versions, or entities.

---

## Phase 8 — Evaluation Harness

Automate:

* per-task metrics
* baseline vs proposed comparisons
* ablations
* error taxonomy reports
* offline inference checks

This harness is part of the academic defense package.

---

## Phase 9 — Minimal Interface

Only after Phases 0–8 are real:

* upload / analyze CLI or simple UI
* span highlighting
* link candidate view
* ranked CVEs
* confidence + explanation

UI demonstrates NLP outputs; it does not define success.

---

# 5. Example End-to-End NLP Trace

```text
Raw:
Aug 11 13:21 sshd[1245]: Failed password for admin from 192.168.1.10 port 55231

T1 Normalization:
event_type = AUTHENTICATION_FAILURE

T2/T3 Entities:
process = sshd
username = admin
source_ip = 192.168.1.10
source_port = 55231
software mention = OpenSSH (if present elsewhere / inferred policy explicit)

T4 Linking:
OpenSSH 8.2 → candidate CPEs (ranked; ambiguous retained)

T5 Ranking:
CVE candidates filtered/ranked by product+version evidence

T6 Explanation:
Template cites spans + link + KB fields only
```

---

# 6. Development Stages (Ordered)

```text
0 Wedge + non-goals
1 Datasets + annotation guide
2 Canonical schema
3 Baselines
4 Improved NLP models
5 KB snapshot for closed set
6 Ranking integration
7 Faithful explanations
8 Eval harness + ablations
9 Minimal UI/CLI demo
```

Anti-pattern:

```text
UI first → prompt an LLM → show CVEs → call it NLP
```

---

# 7. Suggested Experimental Story (Defense Narrative)

A defendable report/thesis chapter structure:

1. **Problem:** heterogeneous security language blocks automated understanding.
2. **Tasks:** formalize T1–T6.
3. **Data:** corpus construction and inter-annotator agreement (if multi-annotator).
4. **Methods:** baselines + proposed models.
5. **Results:** task tables + significance/error analysis.
6. **Ablations:** remove normalization / linking / ranking features.
7. **Case study:** end-to-end analyst-facing example.
8. **Limits:** domain shift, missing versions, KB incompleteness, ambiguity.

---

# 8. Scope Compression (MVP)

### Keep

* 1–2 log formats
* Controlled event taxonomy
* NER + product/version extraction
* Curated alias linking (closed product set)
* Local CVE ranking
* Template explanations with offsets
* Baselines + eval harness

### Cut until proven

* ATT&CK as required output
* Evidence graph reasoning
* Behavioural semantic CVE matching
* Open-world CPE
* Microservice API sprawl
* Research model zoo UI
* Autonomous SOC actions

---

# 9. Definition of Done for an NLP Defense

You can defend CyberLens as an NLP project when you can show:

1. Clear NLP research questions mapped to T1–T6.
2. Labeled data and splits.
3. Baselines and improved models with tables.
4. Entity linking results (not only CVE demo screenshots).
5. Faithfulness evaluation for explanations.
6. Ablations proving where gains come from.
7. A narrow but working end-to-end demo that cannot invent CVEs.
8. Honest limitations.

---

# 10. Development Principle

```text
Don't build the SIEM first.
Don't build the LLM wrapper first.

Wedge
  ↓
Datasets
  ↓
Schema
  ↓
Baselines
  ↓
NLP improvements
  ↓
KB-assisted linking/ranking
  ↓
Faithful explanation
  ↓
Evaluation
  ↓
Minimal demo UI
```

This keeps CyberLens defendable as domain NLP — with vulnerability intelligence as the applied downstream task, not the entire identity of the project.
