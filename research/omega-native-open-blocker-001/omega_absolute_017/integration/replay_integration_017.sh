#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 2 && $# != 4 ]]; then
    printf 'usage: %s BASE16 NEW_DIR [LICENSED_MODULES OWNED_BENELUX_ISO]\n' "$0" >&2
    exit 2
fi
P=$(cd -- "$(dirname "$0")" && pwd)
PYTHON=${PYTHON:-python3.12}
mkdir -m 700 -- "$2"
aux=()
if [[ $# == 4 ]]; then
    aux+=(--modules "$3" --original "$4")
fi
for seed in 437 757; do
    PYTHONHASHSEED="$seed" "$PYTHON" -B -Werror "$P/map_factory_017.py" run --repo "$1" \
        --output "$2/$seed.NON_DRIVABLE" --jobs "${JOBS:-2}" "${aux[@]}" > "$2/$seed.json"
done
cmp "$2/437.json" "$2/757.json"
diff -qr "$2/437.NON_DRIVABLE" "$2/757.NON_DRIVABLE"
"$PYTHON" -B "$P/map_factory_017.py" compare --output "$2/437.NON_DRIVABLE" --other "$2/757.NON_DRIVABLE"
