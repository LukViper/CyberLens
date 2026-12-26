#!/usr/bin/env bash
# Download AIT-LDS v2.1 russellmitchell (no pcaps), run CyberLens, and score alerts.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

AIT="$ROOT/ait"
ZIP="$AIT/download/russellmitchell_no-pcaps.zip"
DATA="$AIT/data"
URL="https://zenodo.org/api/records/19483937/files/russellmitchell_no-pcaps.zip/content"
EXPECT_MD5="abb43a46c70939ad9f98669e3510d2b7"
EXPECT_SIZE="522084364"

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

mkdir -p "$AIT/download" "$DATA" "$AIT/results"

if [[ -x "$ROOT/.venv/bin/python" ]]; then
  PY="$ROOT/.venv/bin/python"
else
  PY="python3"
fi

echo "Downloading russellmitchell_no-pcaps.zip if needed..."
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
# Keep only the files this evaluation scores. unzip patterns are matched against archive paths.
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
  git -C "$ROOT" status --porcelain 2>/dev/null || true
} > "$AIT/commit.txt"

echo "Running CyberLens and scoring..."
"$PY" "$ROOT/eval_ait.py" --data-dir "$DATA" --out-dir "$AIT"

echo "Findings:"
echo "  $AIT/results/summary.json"
echo "  $AIT/results/alerts.csv"
echo "  $AIT/run.log"
echo "  $AIT/commit.txt"
