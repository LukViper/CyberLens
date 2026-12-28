#!/usr/bin/env bash
# Download one AIT-LDS v2.1 scenario without pcaps, run CyberLens, and score alerts.
# Usage: bash run_ait.sh <scenario>
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

SCENARIO="${1:-}"
if [[ -z "$SCENARIO" ]]; then
  echo "Usage: bash run_ait.sh <scenario>" >&2
  echo "Example: bash run_ait.sh wardbeck" >&2
  exit 1
fi

RECORD="19483937"
FILE="${SCENARIO}_no-pcaps.zip"
AIT="$ROOT/ait/$SCENARIO"
ZIP="$ROOT/ait/download/$FILE"
DATA="$AIT/data"

need() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Missing $1. On Debian/Ubuntu/WSL: sudo apt install -y wget unzip python3-venv" >&2
    exit 1
  fi
}

need wget
need unzip
need python3
need md5sum

mkdir -p "$ROOT/ait/download" "$DATA" "$AIT/results"

if [[ -x "$ROOT/.venv/bin/python" ]]; then
  PY="$ROOT/.venv/bin/python"
else
  PY="python3"
fi

echo "Looking up $FILE on Zenodo record $RECORD..."
META="$("$PY" - "$RECORD" "$FILE" <<'PY'
import json, sys, urllib.request
record, name = sys.argv[1], sys.argv[2]
with urllib.request.urlopen(f"https://zenodo.org/api/records/{record}") as resp:
    data = json.load(resp)
for item in data.get("files", []):
    if item.get("key") == name:
        checksum = item.get("checksum", "")
        md5 = checksum.split(":", 1)[-1]
        print(item["size"])
        print(md5)
        print(item["links"]["self"])
        break
else:
    raise SystemExit(f"{name} not found on Zenodo record {record}")
PY
)"
EXPECT_SIZE="$(printf '%s\n' "$META" | sed -n '1p')"
EXPECT_MD5="$(printf '%s\n' "$META" | sed -n '2p')"
URL="$(printf '%s\n' "$META" | sed -n '3p')"

echo "Downloading $FILE if needed..."
if [[ ! -f "$ZIP" ]] || [[ "$(stat -c%s "$ZIP")" != "$EXPECT_SIZE" ]]; then
  wget -c -O "$ZIP" "$URL"
fi

SIZE="$(stat -c%s "$ZIP")"
if [[ "$SIZE" != "$EXPECT_SIZE" ]]; then
  echo "Unexpected zip size: $SIZE (expected $EXPECT_SIZE)" >&2
  exit 1
fi

GOT_MD5="$(md5sum "$ZIP" | awk '{print $1}')"
if [[ "$GOT_MD5" != "$EXPECT_MD5" ]]; then
  echo "Checksum mismatch: $GOT_MD5 (expected $EXPECT_MD5)" >&2
  exit 1
fi
echo "Checksum OK: $GOT_MD5"

echo "Extracting Apache, audit, labels, and dataset.yml..."
rm -rf "$DATA"
mkdir -p "$DATA"
unzip -q -o "$ZIP" \
  "*/dataset.yml" "dataset.yml" \
  "*/gather/*/logs/apache2/*" "gather/*/logs/apache2/*" \
  "*/gather/*/logs/audit/*" "gather/*/logs/audit/*" \
  "*/labels/*/logs/apache2/*" "labels/*/logs/apache2/*" \
  "*/labels/*/logs/audit/*" "labels/*/logs/audit/*" \
  -d "$DATA" || true

if ! find "$DATA" -type d -name gather | grep -q .; then
  echo "Extract failed: gather/ not found under $DATA" >&2
  unzip -l "$ZIP" | head -n 40 >&2
  exit 1
fi

{
  git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo "unknown"
  git -C "$ROOT" describe --tags --exact-match 2>/dev/null || true
  git -C "$ROOT" status --porcelain 2>/dev/null || true
} > "$AIT/commit.txt"

echo "Running CyberLens and scoring..."
"$PY" "$ROOT/eval_ait.py" --data-dir "$DATA" --out-dir "$AIT" --dataset-name "$SCENARIO"

echo "Findings:"
echo "  $AIT/results/summary.json"
echo "  $AIT/results/alerts.csv"
echo "  $AIT/run.log"
echo "  $AIT/commit.txt"
