#!/usr/bin/env bash
# Exact historical base, two clean runs, no acquisition/firmware changes.
set -euo pipefail
if (($# != 3)); then
  echo "usage: $0 REPO_017 STOCK10_ROOT STOCK11_ROOT" >&2
  exit 2
fi
cd "$(dirname "$0")"
W="$(mktemp -d)"
trap 'rm -rf -- "$W"' EXIT
for seed in 683 991; do
  PYTHONHASHSEED="$seed" python3 -B -Werror tmu_clock_018.py \
     --repo "$1" --toolchain-root "$2" --comparison-root "$3" > "$W/$seed.json"
done
cmp "$W/683.json" "$W/991.json"
cmp "$W/683.json" R2D-TMU-CLOCK-018.json
python3 -B -Werror -m unittest -v test_tmu_clock_018
printf 'stock QTest+TCG two clean evidence replays identical: '
sha256sum R2D-TMU-CLOCK-018.json
