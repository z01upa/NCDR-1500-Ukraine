#!/usr/bin/env bash
# Positive are two exact clean bounded replays; optional extra argument is a known foreign non-BNL archive.
set -euo pipefail
if (( $# < 4 || $# > 5 )); then
  echo "Usage: $0 PYTHON EXACT_BASE14 VERIFIED_MODULE_SECTIONS OWNED_BNL [FOREIGN_READONLY_FILE]" >&2
  exit 2
fi
p="$1"; repo=$(realpath "$2"); modules=$(realpath "$3")
disc=$(realpath "$4")
home=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
for seed in 215 733; do
  PYTHONHASHSEED=$seed "$p" -B "$home/native_route_finalize_015.py" --repo "$repo" --modules "$modules" --original "$disc" > "$out/primary-$seed.json"
  cmp "$out/primary-$seed.json" "$home/NAV-RETAINED-ROUTE-015.json"
  PYTHONHASHSEED=$seed "$p" -B "$home/native_route_endpoint_fraction_015.py" --repo "$repo" --modules "$modules" --original "$disc" > "$out/fraction-$seed.json"
  cmp "$out/fraction-$seed.json" "$home/NAV-ENDPOINT-FRACTION-015.json"
  echo "seed $seed: both bounded exact-original receipts match"
done
if [[ $# == 5 ]]; then
  status=0
  "$p" -B "$home/native_route_finalize_015.py" --repo "$repo" --modules "$modules" --original "$5" >"$out/refused.out" 2>"$out/refused.err" || status=$?
  [[ $status = 2 && ! -s "$out/refused.out" ]]
  grep -q 'wrong original media' "$out/refused.err"
  echo 'foreign read-only input: rc=2, stdout=0, before original route-row execution'
fi
(cd "$home"; "$p" -B -Werror -m unittest discover -v && sha256sum -c SHA256-NAV-015.txt)

