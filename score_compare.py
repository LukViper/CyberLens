#!/usr/bin/env python3
"""Score every *_flagged_lines.csv against AIT-LDS labels with one definition set.
Usage: python score_compare.py <dataset_root> <scores_dir>
dataset_root holds gather/ and labels/. Only intranet access and audit logs are scored."""
import csv, json, re, sys
from pathlib import Path

root, scores = Path(sys.argv[1]), Path(sys.argv[2])
# labels that wrap several attack types; ignored by the 'specific' incident definition
UMBRELLA = {"attacker", "foothold", "attacker_http", "escalate"}
EXPECTED = {"access": 9, "audit": 3}  # wardbeck collective anomalies, Beck et al. Table II

def age(p):  # rotated files: .2 is older than .1, which is older than the live log
    m = re.search(r"\.log\.(\d+)$", p.name)
    return -(int(m.group(1)) if m else 0)

def load(source, pattern):
    files = sorted((root / "gather/intranet_server/logs").glob(pattern), key=age)
    if not files:
        sys.exit(f"no {source} logs under {root}")
    seq = []
    for path in files:
        rel = path.relative_to(root).as_posix()
        lab = root / "labels" / path.relative_to(root / "gather")
        labels = {}
        if lab.exists():
            for l in lab.read_text().splitlines():
                if l.strip():
                    row = json.loads(l)
                    labels[row["line"]] = frozenset(row["labels"])
        with open(path, errors="replace", newline="") as fh:
            for n, _ in enumerate(fh, 1):
                seq.append(((rel, n), labels.get(n, frozenset())))
    start = next((i for i, (_, l) in enumerate(seq) if l), None)
    if start is None:
        sys.exit(f"no labelled {source} lines")
    return seq[start:]

def runs(seq, key):
    """Maximal runs of consecutive lines for each value returned by key(labels)."""
    done, live = [], {}
    for line_id, labels in seq:
        now = key(labels)
        for k in list(live):
            if k not in now:
                done.append(live.pop(k))
        for k in now:
            live.setdefault(k, set()).add(line_id)
    return done + list(live.values())

DEFS = {
    "any_attack_run": lambda l: {"attack"} if l else set(),
    "label_set_run": lambda l: {l} if l else set(),
    "specific_label_run": lambda l: (l - UMBRELLA) or ({"+".join(sorted(l))} if l else set()),
    "every_label_run": lambda l: set(l),
}
tests = {"access": load("access", "apache2/*access.log*"), "audit": load("audit", "audit/audit.log*")}
incidents = {d: {s: runs(seq, k) for s, seq in tests.items()} for d, k in DEFS.items()}

print("test lines:", {s: len(q) for s, q in tests.items()})
print("incident counts (paper: access 9, audit 3)")
for d in DEFS:
    got = {s: len(v) for s, v in incidents[d].items()}
    print(f"  {d:20s} {got}{'  <-- matches paper' if got == EXPECTED else ''}")

out = {}
for path in sorted(scores.glob("*_flagged_lines.csv")):
    with open(path, newline="") as fh:
        flagged = {(r["file"], int(r["line"])) for r in csv.DictReader(fh)}
    name = path.name.removesuffix("_flagged_lines.csv")
    known = {i for q in tests.values() for i, _ in q}
    if flagged - known:
        print(f"WARNING {name}: {len(flagged - known)} flagged lines are outside the test set")
    out[name] = {}
    for scope in ("access", "audit", "combined"):
        srcs = list(tests) if scope == "combined" else [scope]
        seq = [x for s in srcs for x in tests[s]]
        hit = {i for i, _ in seq} & flagged
        attack = {i for i, l in seq if l}
        tp, fp = len(hit & attack), len(hit - attack)
        benign = len(seq) - len(attack)
        row = dict(tp=tp, fp=fp, fn=len(attack) - tp,
                   precision=round(tp / (tp + fp), 6) if tp + fp else 0.0,
                   line_recall=round(tp / len(attack), 6) if attack else 0.0,
                   false_alerts_per_1000=round(1000 * fp / benign, 3) if benign else 0.0)
        for d in DEFS:
            runs_ = [r for s in srcs for r in incidents[d][s]]
            row[d] = f"{sum(bool(r & flagged) for r in runs_)}/{len(runs_)}"
        out[name][scope] = row

(scores / "shared_scores.json").write_text(json.dumps(out, indent=2))
for name, scopes in out.items():
    for scope, row in scopes.items():
        print(name, scope, row)
