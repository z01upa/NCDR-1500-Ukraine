#!/usr/bin/env bash
set -euo pipefail
if [[ $# != 15 ]]; then
    printf 'usage: %s R15 R14 R11 R9 R8 H26ZIP MF002ZIP DECODED MODULES ORIGINAL QEMU10 QEMU11 GCC14 SH4_LINUX NEW_PRIVATE_DIR\n' "$0" >&2
    exit 2
fi
P=$(cd -- "$(dirname "$0")" && pwd)
PYTHON=${PYTHON:-python}
args=(--repo "$1" --repo-014 "$2" --repo-011 "$3" --repo-009 "$4" --repo-008 "$5"
      --h26-zip "$6" --mf002-zip "$7" --decoded "$8" --modules "$9" --benelux "${10}"
      --toolchain-root "${11}" --comparison-root "${12}" --sh4cc-root "${13}" --kernel "${14}")
dest=${15}
mkdir -m 700 -- "$dest"
"$PYTHON" -B "$P/freeze_lanes_016.py" | cmp - "$P/LANE-PINS-016.json"
for seed in 683 997; do
  PYTHONHASHSEED="$seed" "$PYTHON" -B "$P/map_factory_016.py" run --profile campaign \
       --jobs "${JOBS:-2}" "${args[@]}" --output "$dest/$seed.NON_DRIVABLE" > "$dest/$seed.json"
done
cmp "$dest/683.json" "$dest/997.json"
diff -qr "$dest/683.NON_DRIVABLE" "$dest/997.NON_DRIVABLE"
"$PYTHON" -B "$P/map_factory_016.py" compare --output "$dest/683.NON_DRIVABLE" --other "$dest/997.NON_DRIVABLE"
