#!/usr/bin/env bash
set -euo pipefail
if (( $# < 4 || $# > 5 )); then
    printf 'usage: %s BASE15 MODULES PINNED_BENELUX OUT_NEVER_EXISTS [ROAD016.NON_DRIVABLE]\n' "$0" >&2
    exit 2
fi
base=$1
mods=$2
iso=$3
out=$4
road=${5-}
P="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
python=${PYTHON:-python3.12}
mkdir -- "$out"
for seed in 173 619; do
    capsule="$out/$seed.NON_DRIVABLE.pdx"
    PYTHONHASHSEED=$seed "$python" -B "$P/author_pdx_016.py" --repo "$base" \
        --modules "$mods" --original "$iso" --output "$capsule" > "$out/$seed.json"
    cmp "$out/$seed.json" "$capsule/RECEIPT.json"
    if [[ -n $road ]]; then
        for layout in A B; do
            PYTHONHASHSEED=$seed "$python" -B "$P/address_handoff_016.py" --repo "$base" \
                --pdx-output "$capsule" --road-layout "$road/$layout" > "$out/$seed-handoff-$layout.json"
        done
    fi
done
cmp "$out/173.json" "$out/619.json"
diff -qr "$out/173.NON_DRIVABLE.pdx" "$out/619.NON_DRIVABLE.pdx"
if [[ -e "$P/AUTHOR-PDX-016.json" ]]; then
    cmp "$out/173.json" "$P/AUTHOR-PDX-016.json"
fi
if [[ -n $road ]]; then
    for layout in A B; do
        cmp "$out/173-handoff-$layout.json" "$out/619-handoff-$layout.json"
        if [[ -e "$P/ADDRESS-HANDOFF-016-$layout.json" ]]; then
            cmp "$out/173-handoff-$layout.json" "$P/ADDRESS-HANDOFF-016-$layout.json"
        fi
    done
fi
OMEGA016_BASE="$base" "$python" -B -Werror -m unittest discover -s "$P" -p 'test_author_pdx_016.py' -v
