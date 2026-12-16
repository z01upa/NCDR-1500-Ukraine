#!/usr/bin/env bash
set -euo pipefail
if (($# < 1 || $# > 2)); then
    echo "usage: $0 FINAL_EXECUTION_SOURCE_TREE [EXACT_SIX_FILE_947b_DIRECTORY]" >&2
    exit 2
fi
root=$(cd -- "$(dirname -- "$0")" && pwd -P)
tree=$(cd -- "$1" && pwd -P)
py=${PYTHON:-python3.12}
prev="$tree/evidence/omega-final-execution"
export PYTHONPATH="$prev/address:$prev/transport:$prev/visual:$tree/evidence/omega-genesis/pdx:$tree"
for lane in address transport visual media; do
    (cd "$root/$lane"; "$py" -B -m unittest discover -v -p 'test_*.py')
done
if (($# == 2)); then
    out=$(mktemp)
    trap 'rm -f "$out"' EXIT
    "$py" -B "$root/release/qa_matrix.py" "$tree/factory.sh" "$2" > "$out"
    cmp "$root/release/ACCEPTANCE.json" "$out"
    echo 'Exact 947b artifact: stage/verify pass; media release refused.'
fi
