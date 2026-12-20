#!/bin/bash
# Execute two deterministic address/search transactions on actual MP0 A/B.
# Usage: replay_resources_018.sh BASE17 BASE16 ROAD_A ROAD_B NEW.NON_DRIVABLE [MODULES [ORIGINAL [H26]]]
set -euo pipefail
cd -- "$(dirname -- "$0")"
if [ "$#" -lt 5 ] || [ "$#" -gt 8 ]; then
    echo 'usage: replay_resources_018.sh BASE17 BASE16 ROAD_A ROAD_B NEW.NON_DRIVABLE [MODULES [ORIGINAL [H26]]]' >&2
    exit 2
fi
r=$1 old=$2 a=$3 b=$4 out=$5 mod=${6:-} iso=${7:-} h26=${8:-}
p=${PYTHON:-python3}
if [[ "$out" != /*.NON_DRIVABLE || -e "$out" || -L "$out" ]]; then
    echo 'fresh absolute .NON_DRIVABLE output required' >&2
    exit 2
fi
mkdir -m 0700 "$out"
export OMEGA018_BASE17="$r" OMEGA018_BASE16="$old"
for seed in 193 751; do
    export PYTHONHASHSEED=$seed
    dest="$out/$seed"
    mkdir -m 0700 "$dest"
    "$p" -B -Werror -m unittest -v test_search_quartet_018 > "$dest/UNIT.stdout" 2> "$dest/UNIT.log"
    "$p" -B -Werror unified_resources_018.py --base17 "$r" --base16 "$old" \
        --road-profile "$a" --output "$dest/A.NON_DRIVABLE" > "$dest/RESOURCES-A.json"
    "$p" -B -Werror unified_resources_018.py --base17 "$r" --base16 "$old" \
        --road-profile "$b" --output "$dest/B.NON_DRIVABLE" > "$dest/RESOURCES-B.json"
    "$p" -B -Werror compare_search_editions_018.py --base17 "$r" --road-A "$a" --road-B "$b" \
        --pack-A "$dest/A.NON_DRIVABLE" --pack-B "$dest/B.NON_DRIVABLE" > "$dest/PAIR.json"
    if [ -n "$mod" ]; then
        "$p" -B -Werror native_search_018.py --base17 "$r" --base16 "$old" \
            --road-profile "$a" --modules "$mod" > "$dest/NATIVE-A.json"
        "$p" -B -Werror native_search_018.py --base17 "$r" --base16 "$old" \
            --road-profile "$b" --modules "$mod" > "$dest/NATIVE-B.json"
    fi
    if [ -n "$iso" ]; then
        "$p" -B -Werror original_search_018.py "$r" "$iso" > "$dest/ORIGINAL.json"
    fi
    if [ -n "$h26" ]; then
        "$p" -B -Werror h26_access_intake_018.py "$h26" > "$dest/H26-ACCESS.json"
    fi
done
diff -qr --exclude='UNIT.log' "$out/193" "$out/751"
for seed in 193 751; do
    grep -E '^Ran 20 tests|^OK$' "$out/$seed/UNIT.log"
done
printf 'Resource replay identical (excluding unit runtime); BLOCKER 001 / NO_GO. No ISO.\n'
