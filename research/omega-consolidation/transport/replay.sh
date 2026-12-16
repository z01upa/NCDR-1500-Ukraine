#!/usr/bin/env bash
set -euo pipefail
# Arguments: PRIORITY module folder, MAP FACTORY tree, pypcode path, geometry receipt,
# combined receipt, omission CSV, private source table, original MP0, local ROM root.
export PYTHONPATH="$1:$2:$3${PYTHONPATH:+:$PYTHONPATH}"
shift 3
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
python3 -B producer.py "$@" > "$tmp"
cmp "$tmp" PRODUCER.json
cat "$tmp"
