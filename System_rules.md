# CYBERLENS

## System Rules Documentation

**Document Type:** System Rules  
**Version:** 2.0  
**Purpose:** Mandatory behavioural constraints that keep CyberLens scientifically defensible as an NLP system and operationally trustworthy as an analytical assistant.

---

# 1. Purpose

These rules prevent:

* Presenting CyberLens as a CVE tool with cosmetic NLP.
* Unsupported vulnerability claims.
* Hallucinated CVEs or entities.
* Untraceable linguistic conclusions.
* Free-form generative reasoning that invents facts.
* Confusing model confidence with vulnerability severity.
* Skipping dataset/baseline discipline.

Core rule:

> **No linguistic claim without span evidence, no vulnerability without verified KB identity, no explanation without traceability, no NLP performance claim without evaluation.**

---

# 2. NLP Identity Rules

### Rule ID1 — NLP Is the Primary Claim

Academic and technical descriptions of CyberLens must lead with tasks T1–T6 (normalization, NER, product/version extraction, entity linking, evidence-conditioned ranking, faithful explanation).

CVE lookup may be demonstrated, but must not replace the NLP thesis.

---

### Rule ID2 — Knowledge Base Is Downstream

CPE/CVE resources are link/ranking vocabularies and evidence stores. They do not substitute for language understanding.

---

### Rule ID3 — No LLM-Only Pipeline

The system must not follow:

```text
Log → Generative Model → CVE
```

Generative models, if used, may assist only inside constrained stages (e.g., explanation wording over filled slots) and never invent CVE IDs, versions, or entities.

---

# 3. Evidence & Span Rules

### Rule E1 — Span Provenance

Every extracted entity and normalization decision should reference source text offsets when derived from text.

---

### Rule E2 — Evidence Requirement

CyberLens shall not classify a vulnerability as confirmed without supporting evidence.

---

### Rule E3 — No Evidence = No Strong Claim

If evidence is insufficient, report:

```text
Insufficient evidence
```

---

### Rule E4 — Preserve Original Evidence

Normalization must retain original text alongside canonical labels.

```text
Original Evidence
+
Normalized Representation
+
Offsets / Provenance
```

---

# 4. Task Rules (T1–T6)

### Rule T1 — Normalize Before Higher Semantics

Raw heterogeneous phrasing should be normalized to canonical event types before downstream semantic leaps.

Normalization labels must come from a controlled vocabulary.

---

### Rule T2 — Domain NER Completeness

Minimum entity types remain mandatory targets for extraction and evaluation:

IP, Port, Username, Process, Software, Version, OS, File, Domain, Event, Timestamp.

---

### Rule T3 — Version Integrity

Version strings must be extracted, not fabricated. Missing version = explicit NULL/unresolved.

---

### Rule T4 — Linking Under Ambiguity

If product A ≈ product B cannot be resolved confidently, retain multiple link candidates.

Blind single CPE assignment from weak string overlap is forbidden.

---

### Rule T5 — Ranking Needs Linguistic Grounding

CVE candidates must be conditioned on linked products/versions and/or normalized context derived from text.

The system must not emit a CVE solely because an LLM mentioned it.

---

### Rule T6 — Faithful Explanation Only

Explanations answer:

```text
What text was observed?
What was normalized/extracted?
What was linked?
Why were these CVEs ranked?
```

Explanations must not introduce facts absent from evidence spans or KB records.

---

# 5. Dataset & Evaluation Rules

### Rule D1 — No Metric Without a Dataset

Claims about NLP accuracy require labeled data, split definitions, and metric definitions.

---

### Rule D2 — Baselines Before Claims of Superiority

A proposed model cannot be called an improvement without comparison to documented baselines for that task.

---

### Rule D3 — Ablations for End-to-End Claims

If end-to-end CVE usefulness improves, ablations must show whether gains come from normalization, NER, linking, ranking, or KB coverage.

---

### Rule D4 — Error Taxonomy

Evaluation reporting should separate:

* linguistic errors (normalization/NER)
* linking errors
* KB coverage misses
* ranking errors
* explanation faithfulness errors

---

# 6. CPE / Entity Linking Rules

### Rule CPE1 — CPE Is a Link Target Vocabulary

CPE supports entity linking; it is not itself an NLP model.

---

### Rule CPE2 — Closed Set First

MVP linking uses a curated product alias inventory. Open-world linking is a later research extension.

---

### Rule CPE3 — Version-Aware Linking

Where version text exists, linking/ranking must consider version compatibility.

---

### Rule CPE4 — Observed vs Inferred vs Unresolved

Product identity status must be explicit:

```text
Observed | Inferred | Unresolved
```

Inferred links receive lower confidence ceilings.

---

# 7. CVE Rules

### Rule CVE1 — No CVE Hallucination

Only CVE IDs present in the local knowledge base may be reported.

---

### Rule CVE2 — Candidate vs Confirmed

Potential CVE ≠ confirmed vulnerability.

---

### Rule CVE3 — Version Gate for Strong Confidence

Strong confidence requires compatible observed/inferred version evidence where the CVE defines affected ranges.

---

### Rule CVE4 — Rank; Do Not Arbitrary-Pick

When multiple CVEs fit, rank them.

---

# 8. Confidence Rules

Confidence ≠ severity.

```text
Severity: HIGH
Confidence: LOW
```

is valid.

Confidence measures strength of linguistic + linking + evidence support. Severity is KB/impact metadata.

---

# 9. Offline Rules

### Rule OFF1

Core NLP inference and KB lookup must work offline.

---

### Rule OFF2

External KB sync may be periodic.

---

### Rule OFF3

Report model versions and KB version/date on every analysis.

---

### Rule OFF4

Missing/outdated KB or model artifacts must be explicit.

---

# 10. Security Rules

### Rule SEC1 — Read-only analysis by default.

### Rule SEC2 — No automatic exploitation.

### Rule SEC3 — No automatic destructive remediation.

---

# 11. Data Rules

### Rule DATA1 — Original data preserved for audit.

### Rule DATA2 — All inputs map toward canonical schema after NLP stages.

### Rule DATA3 — Missing fields are explicit (never fabricated).

### Rule DATA4 — Timestamps preserved carefully when present.

---

# 12. Decision Priority Rules

When components disagree:

```text
Original Evidence Spans
        >
Structured KB Records
        >
Validated Rules
        >
Supervised NLP Predictions
        >
Generative Wording
```

Generative components never override authoritative evidence or KB identifiers.

---

# 13. Failure Rules

| Failure | Required output |
| --- | --- |
| Normalization failure | `Event type unresolved` |
| NER failure | `Entity extraction incomplete` |
| Linking failure | `Product identity unresolved` |
| KB failure | `Vulnerability intelligence unavailable` |
| Insufficient evidence | `Unable to establish a reliable finding` |

Transparent failure is mandatory; fabrication is forbidden.

---

# 14. Development Defense Rules

### Rule DEF1 — Wedge First

Defend one log family and a closed product set before claiming general cybersecurity NLP.

---

### Rule DEF2 — Hybrid Is Allowed, Laziness Is Not

Rules/regex are valid baselines and components. A project that only ships regex and calls itself transformer-NLP is not defensible.

---

### Rule DEF3 — UI Is Not Evidence of NLP

Dashboards do not substitute for datasets, metrics, and error analysis.

---

# 15. Core System Rule

> **Understand the language first. Link second. Rank third. Explain only what the evidence supports.**
