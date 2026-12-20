#!/usr/bin/env bash
# Private compilation only; fails closed and never produces an ISO.
set -euo pipefail
if (($#!=2 && $#!=3)); then
  echo "usage: $0 EXACT_OMEGA016_REPO NEW_PRIVATE_DIRECTORY [PRIVATE_LICENSED_MODULES]" >&2
  exit 2
fi
BASE=$(realpath "$1")
OUT=$2
HERE=$(cd "$(dirname "$0")" && pwd -P)
PY=${PYTHON:-python3}
if (($#==3)); then
  MODE=(--modules "$(realpath "$3")")
  PIN=AUTHOR-ROAD-017-NATIVE.json
else
  MODE=()
  PIN=AUTHOR-ROAD-017-PORTABLE.json
fi
mkdir -m 700 "$OUT"
OUT=$(realpath "$OUT")
cd "$HERE"
for seed in 291 877; do
  PYTHONHASHSEED=$seed "$PY" -B -Werror author_road_017.py --repo "$BASE" "${MODE[@]}" \
    --output "$OUT/$seed.NON_DRIVABLE" > "$OUT/$seed.json"
done
cmp "$OUT/291.json" "$OUT/877.json"
cmp "$OUT/291.json" "$PIN"
diff -qr "$OUT/291.NON_DRIVABLE" "$OUT/877.NON_DRIVABLE"
rc=0
"$PY" -B author_road_017.py --repo "$BASE" --require-complete \
   --output "$OUT/STRICT.NON_DRIVABLE" > "$OUT/strict.stdout" 2> "$OUT/strict.stderr" || rc=$?
test "$rc" = 3 && test ! -s "$OUT/strict.stdout" && test ! -e "$OUT/STRICT.NON_DRIVABLE"
OMEGA017_BASE=$BASE "$PY" -B -Werror -m unittest -v test_road_017
