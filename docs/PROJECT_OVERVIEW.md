# CyberLens Project Overview

Audit date: 2026-12-30. Audited state: commit `48f5aac` on `master` plus the uncommitted working tree.

## What CyberLens is

CyberLens is a local, offline-first Python application (package `cyberlens`, version `0.1.0`) that turns raw system logs into structured, evidence-backed findings. The repository now holds two largely independent products behind one command-line interface:

1. **Security log analysis** (`cyberlens analyze`, `cyberlens serve`). An NLP pipeline classifies each log line, extracts entities, links software mentions to a closed product catalog, ranks candidate CVEs from a local knowledge base, and writes a templated explanation. Rule-based and statistical detectors add attack alerts and multi-line correlations.
2. **Device health utility** (`cyberlens inspect`, `cyberlens app`, `cyberlens chat`). A read-only tool inspects the current computer's logs, names the likely culprit and cause of crashes or discrepancies, suggests fixes, and optionally forwards the report to an AI assistant using the user's own API key.

The device health app can be downloaded from https://cyberlens-download.vercel.app.

## Problem statement

- **Security analysis.** Security systems describe the same event in incompatible wording ("Failed password for admin", "authentication failed", "invalid credentials"). Software names are ambiguous and versions are often missing. CyberLens applies measurable NLP tasks before consulting vulnerability data, so that it never invents a CVE. Source: `system_specification.md` sections 1–2.
- **Device health.** Crash and fault evidence is scattered across the kernel journal, crash dumps, and the Windows Event Log. The utility gathers it and presents a culprit, cause, and fix steps. No separate design document exists for this product; this description comes from the code and `README.md`.

## Origin

CyberLens began as an academic project for the course 23CSE471 Natural Language Processing (`NLP_Architecture.md`, `CyberLens_NLP_Faculty_Presentation.pptx`). An earlier concept of a broader cybersecurity analysis platform was narrowed into an NLP project (`CyberLens_Development_Grill.docx`, `CyberLens_NLP_Refinement.docx`). Attack detection, AIT-LDS benchmarking, and device health were added in December 2026.

## Target users

| User | Need | Source |
| --- | --- | --- |
| Level-1 SOC analyst | Inspect normalized events, evidence spans, and findings | `system_specification.md` 6.1 |
| NLP researcher | Train models, run baselines and ablations | `system_specification.md` 6.2 |
| Security administrator | Manage KB snapshots and model artifacts | `system_specification.md` 6.3 (no dedicated tooling beyond scripts) |
| Individual computer owner | Diagnose their own machine | `README.md` device health section |

## Features

| Area | Feature | Status |
| --- | --- | --- |
| Security | T1–T6 NLP pipeline with local CVE knowledge base | Implemented and verified |
| Security | Optional CRF NER and learning-to-rank models | Implemented and verified |
| Security | Web, host, audit, DNS, baseline, and Sigma-subset detection | Implemented and verified |
| Security | Multi-event correlation | Implemented and verified |
| Security | CLI, JSON, and HTML reporting | Implemented and verified |
| Security | Flask REST API, analyst UI, SQLite run store | Implemented and verified |
| Security | NLP evaluation harness with ablations | Implemented and verified |
| Security | NVD CVE synchronization | Partially implemented |
| Evaluation | AIT-LDS scoring and AMiner comparison | Partially implemented (provisional results) |
| Device | Linux inspection and diagnosis | Implemented and verified |
| Device | Windows inspection | Partially implemented |
| Device | Online solution lookup | Implemented but not verified |
| Device | Tkinter desktop dashboard and browser dashboard | Implemented and verified (smoke level) |
| Device | BYOK AI assistant | Partially implemented |
| Device | UpdateGuard bridge payload | Partially implemented |

Full detail is in [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md).

## Scope

**In scope:** batch analysis of text logs (syslog/auth, Apache access and error, auditd, dnsmasq, simple firewall lines); a closed set of 22 products and 26 CVEs; read-only device inspection on Linux and, more narrowly, Windows.

**Declared out of scope** in `MVP_CONTRACT.md`, `Updated task.md`, and `system_specification.md`: ATT&CK enrichment, knowledge graphs, microservices, open-world CPE linking, LLM CVE prediction, transformer or BiLSTM production models, multi-annotator agreement, full SIEM replacement, and any automatic exploitation or remediation.

**Absent from the repository:** authentication, multi-user support, streaming ingestion, scheduled jobs, containers, CI/CD, and hosting.

## Maturity

CyberLens is a **research prototype**, version `0.1.0`, intended for local single-user use.

- The security pipeline is the most mature part. The full suite of 70 tests passed on the audited machine.
- NLP metrics come from very small curated sets (20–43 rows per task).
- AIT-LDS results are labeled provisional and depend heavily on one HTTP scan correlation rule.
- The device utility is about a day old, tuned around one NVIDIA laptop, and has open security and correctness issues.
- The web server has no authentication and allows any cross-origin caller by default. It is unsafe to expose on a network. See [KNOWN_ISSUES_AND_ROADMAP.md](KNOWN_ISSUES_AND_ROADMAP.md).
- The GitHub repository is public and has no license file.

## Existing documentation

| File | Content | Currency |
| --- | --- | --- |
| `MVP_CONTRACT.md` | Locked MVP wedge and success criteria | Historical, still relevant for invariants |
| `system_specification.md`, `System_rules.md`, `NLP_Architecture.md`, `Development_workflow.md` | v2.0 design intent and rules | Predate detection and device health |
| `Updated task.md` | MVP completion checklist | Stale; says "Project complete" |
| `reports/EVAL_REPORT.md` | NLP metrics dated 2026-12-26 | Partly stale |
| `data/ANNOTATION_GUIDE.md` | Dataset labeling rules | Current, with minor drift |
| `CyberLens_Development_Grill.docx`, `CyberLens_NLP_Refinement.docx`, `CyberLens_NLP_Faculty_Presentation.pptx` | Design review, reframing, course presentation | Historical |

## Documentation index

- [AI_HANDOVER.md](AI_HANDOVER.md): start here if you are taking over
- [ARCHITECTURE.md](ARCHITECTURE.md)
- [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md)
- [TECHNICAL_REFERENCE.md](TECHNICAL_REFERENCE.md)
- [DEVELOPMENT_SETUP.md](DEVELOPMENT_SETUP.md)
- [DEPLOYMENT.md](DEPLOYMENT.md)
- [DECISIONS_AND_HISTORY.md](DECISIONS_AND_HISTORY.md)
- [KNOWN_ISSUES_AND_ROADMAP.md](KNOWN_ISSUES_AND_ROADMAP.md)
- [CHANGELOG.md](CHANGELOG.md)
