# CyberLens Annotation Guide

**Version:** 1.0  
**Corpus wedge:** Linux syslog / auth-style lines and Apache/httpd software banners  
**Related:** `MVP_CONTRACT.md` · `data/products.json`

---

## General rules

1. **Raw text is immutable.** Never normalize whitespace or casing in stored `text`; offsets must match the stored string exactly.
2. **Character offsets are half-open:** `[start, end)` — Python slice semantics.
3. **Do not fabricate** versions, products, CVEs, or usernames not present in the line.
4. Every row must include `"source": "real"` or `"source": "template"` and a `"split"` field (`train` | `dev` | `test` | `validation`).
5. Real validation rows (`data/datasets/real/`) use `"split": "validation"` and must **never** be used for T1 training.

---

## D1 — Event normalization (T1)

**File:** `d1_normalization.jsonl`  
**Fields:** `text`, `event_type`, `split`, `source`

### Controlled labels

| Label | When to use |
| --- | --- |
| `AUTHENTICATION_FAILURE` | Failed login, bad password, invalid credentials, auth failure |
| `AUTHENTICATION_SUCCESS` | Accepted password/key, session opened, successful login |
| `PRIVILEGE_ESCALATION` | sudo, pkexec, setuid, privilege change |
| `PROCESS_CREATION` | Process/exec/spawn started (not generic daemon online) |
| `NETWORK_CONNECTION` | Connection accepted/from/to, firewall accept, dst port |
| `SERVICE_ERROR` | error, fatal, segfault, panic, failed to start service |
| `SOFTWARE_BANNER` | Server version, product/version banner, listening with version |
| `UNRESOLVED` | cron, DHCP, dbus, logrotate, or other lines without a T1 cue |

If multiple cues appear, prefer the **primary security semantics** (e.g. failed password → `AUTHENTICATION_FAILURE` even if sshd is mentioned).

---

## D2 — NER spans (T2)

**File:** `d2_ner.jsonl`  
**Fields:** `text`, `entities[]`, optional `product_version`, `split`, `source`

Each entity: `{"type": "...", "text": "...", "start": int, "end": int}`

### Entity types

| Type | Examples | Offset notes |
| --- | --- | --- |
| `ip` | `192.168.1.10` | Full dotted quad |
| `port` | `55231` | Digits only, not the word `port` |
| `username` | `admin`, `root` | User referenced in auth context |
| `process` | `sshd` from `sshd[1245]` | Process name only, not `[pid]` |
| `software` | `Apache`, `OpenSSH`, `nginx` | Product mention text as written |
| `version` | `2.4.49`, `7.6` | Version string only |
| `os` | `Unix`, `Ubuntu` | OS token in parentheses or explicit |
| `file` | `/bin/bash`, `evil.exe` | Path or filename |
| `domain` | `evil.example.com` | Hostname with TLD |
| `timestamp` | `Aug 11 13:21:05` | As it appears in the line |

### BIO (for CRF training)

Map types to BIO tags per token: `B-ip`, `I-ip`, `B-software`, …, `O` for outside.

### Overlap

Prefer longest non-overlapping spans. IP addresses beat partial version fragments inside them.

### Optional `product_version`

List of `[product_name, version]` pairs when both are evidenced, e.g. `[["Apache", "2.4.49"]]`.

---

## D3 — Product linking (T4)

**File:** `d3_linking.jsonl`  
**Fields:** `text`, `product_id`, optional `version`, `split`, `source`

- `product_id`: canonical ID from `data/products.json`, or `null` if no product in closed set.
- `version`: string if present in text, else omit or `null`.
- Ambiguous cases: gold is the **best** single product if one clearly dominates; note ambiguity in comments field if added.

---

## D4 — CVE ranking (T5)

**File:** `d4_ranking.jsonl`  
**Fields:** `text`, `event_type`, `relevant_cves[]`, `split`, `source`

- `relevant_cves`: CVE IDs from `data/cve_store.json` that match linked product **and** version evidence.
- Include all applicable CVEs when version is in an affected range (e.g. Apache 2.4.49 → both path traversal CVEs if in store).

---

## D5 — Explanation faithfulness (T6)

**File:** `d5_faithfulness.jsonl`  
**Fields:** `text`, `event_type`, `relevant_cves[]`, `faithful`, optional `unsupported[]`, `split`, `source`

- `faithful`: human judgment — does a template explanation citing only extracted spans + ranked KB CVEs avoid extra facts?
- `unsupported`: list of CVE IDs or version strings that must **not** appear unless in evidence/KB ranking.

Automatic eval also checks CVE-ID presence; human `faithful` is the gold standard for defense reporting.

---

## Split policy

| Split | Use |
| --- | --- |
| `train` | Fit T1 TF–IDF, train T2 CRF |
| `dev` | Tune thresholds (optional) |
| `test` | Template held-out metrics |
| `validation` | Real independently labeled lines — report separately, never train |

---

## Quality checks

Run after editing datasets:

```bash
python scripts/generate_datasets.py --validate-real
```

Checks: valid JSON, offsets match text, event types in enum, product_ids in catalog, CVE IDs in store.
