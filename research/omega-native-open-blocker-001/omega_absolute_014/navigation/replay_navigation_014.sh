#!/bin/sh
# Exact two clean local processes; no writing input or release media.
set -eu
if [ "$#" -ne 4 ]; then
    printf 'Usage: %s PYTHON EXACT_013_CHECKOUT ORIGINAL_SECTIONS ORIGINAL_CD_7184\n' "$0" >&2
    exit 2
fi
PY=$1
R=$2
M=$3
BNL=$4
cd "$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
T=$(mktemp -d)
trap 'rm -f "$T/211.json" "$T/819.json"; rmdir "$T"' EXIT
"$PY" -B -Werror -m unittest -v test_native_route_join_014
for seed in 211 819; do
    PYTHONHASHSEED=$seed "$PY" -B native_route_join_014.py --repo "$R" --modules "$M" \
        --original "$BNL" > "$T/$seed.json"
done
cmp "$T/211.json" "$T/819.json"
cmp "$T/211.json" NAV-ROUTE-JOIN-014.json
sha256sum -c SHA256-NAV-014.txt
