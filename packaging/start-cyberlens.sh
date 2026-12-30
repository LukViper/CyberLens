#!/bin/sh
# Start the CyberLens desktop app on Linux.
here=$(dirname -- "$(readlink -f -- "$0")")
if ! command -v python3 >/dev/null 2>&1; then
  echo "CyberLens needs Python 3.10 or newer. Install python3 with your package manager." >&2
  exit 1
fi
exec python3 "$here/cyberlens_app.py" "$@"
