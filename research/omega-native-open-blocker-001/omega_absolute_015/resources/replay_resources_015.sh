#!/usr/bin/env bash
set -euo pipefail
if (($# != 4)); then
    echo "usage: $0 BASE14 EXTRACTED_MODULES OWNED_BENELUX NEW_LAB_DIR" >&2
    exit 2
fi
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PY="${PYTHON:-python3}"
PY="$(command -v "$PY")"
R="$(realpath "$1")"; M="$(realpath "$2")"; B="$(realpath "$3")"
mkdir -- "$4"
O="$(realpath "$4")"
cd "$HERE"
export PYTHONDONTWRITEBYTECODE=1
for seed in 277 809; do
    PYTHONHASHSEED="$seed" "$PY" -B -Werror corners_resource_015.py \
        --repo "$R" --modules "$M" --original "$B" --out "$O/$seed.NON_DRIVABLE.corners" > "$O/$seed.json"
    cmp -- "$O/$seed.json" CORNERS-PHYSICAL-015.json
    echo "seed $seed: exact stock DEFLATE, headers and rows; all 11 byte/lineage negatives rejected"
done
cmp -- "$O/277.json" "$O/809.json"
diff -qr -- "$O/277.NON_DRIVABLE.corners" "$O/809.NON_DRIVABLE.corners"
cmp -- "$O/277.NON_DRIVABLE.corners/RECEIPT.json" "$O/277.json"
"$PY" -B -Werror -m unittest -v test_corners_resource_015
if "$PY" -B corners_resource_015.py --repo "$R" --modules "$M" --original "$B" \
       --out "$O/277.NON_DRIVABLE.corners" >"$O/stale.stdout" 2>"$O/stale.stderr"; then
    echo "unexpected occupied output success" >&2; exit 1
else
    test "$?" = 2
fi
test ! -s "$O/stale.stdout"
grep -qx 'refused: require fresh .NON_DRIVABLE.corners output' "$O/stale.stderr"
if "$PY" -B corners_resource_015.py --repo "$R" --modules "$M" --original CORNERS-PHYSICAL-015.json \
       --out "$O/foreign.NON_DRIVABLE.corners" >"$O/foreign.stdout" 2>"$O/foreign.stderr"; then
    echo "unexpected original substitution success" >&2; exit 1
else
    test "$?" = 2
fi
test ! -s "$O/foreign.stdout"; test ! -e "$O/foreign.NON_DRIVABLE.corners"
grep -qx 'refused: original BeNeLux size' "$O/foreign.stderr"
echo "CLI negatives: occupied output and wrong original, exit 2 and zero stdout; no object replaced"
echo "recursively identical private output; no acceptance"

