#!/usr/bin/env bash
set -euo pipefail
if (( $# < 4 || $# > 5 )); then
  printf '%s\n' "usage: $0 REPO018 REPO017 REPO016 FRESH_PRIVATE_DIRECTORY [PINNED_H26_ARCHIVE]" >&2
  exit 2
fi
base18=$(realpath -- "$1")
base17=$(realpath -- "$2")
base16=$(realpath -- "$3")
mkdir -- "$4"
out=$(realpath -- "$4")
if [[ $# == 5 ]]; then archive=$(realpath -- "$5"); fi
lane=$(cd -- "$(dirname -- "$0")" && pwd -P)
cd "$lane"
export LC_ALL=C PYTHONDONTWRITEBYTECODE=1
export OMEGA019_BASE18="$base18" OMEGA019_BASE17="$base17" OMEGA019_BASE16="$base16"
python=${PYTHON:-python3}
osm="$base18/research/omega-native-open-blocker-001/map_factory_002/Kharkiv-Kosmichna-MF002.osm"
for seed in 547 833; do
  export PYTHONHASHSEED=$seed
  args=(--base18 "$base18" --base17 "$base17" --base16 "$base16")
  "$python" -B -Werror -m unittest discover -v >"$out/unit-$seed.raw" 2>&1
  sed -E 's/(Ran [0-9]+ tests) in .+s/\1 (elapsed time omitted)/' \
      "$out/unit-$seed.raw" >"$out/unit-$seed.txt"
  "$python" -B profile_019.py --base18 "$base18" scale --base17 "$base17" --base16 "$base16" >"$out/scale-$seed.json"
  "$python" -B verify_controls_019.py "${args[@]}" >"$out/controls-$seed.json"
  "$python" -B profile_019.py --base18 "$base18" inspect --osm "$osm" >"$out/archive-$seed.json"
  if [[ -n ${archive-} ]]; then
    "$python" -B h26_source_gate_019.py "$archive" >"$out/h26-gate-$seed.json"
  fi
done
for pair in unit:txt scale:json controls:json archive:json; do
  n=${pair%:*}; k=${pair#*:}
  cmp "$out/$n-547.$k" "$out/$n-833.$k"
done
if [[ -n ${archive-} ]]; then cmp "$out/h26-gate-547.json" "$out/h26-gate-833.json"; fi
printf '%s\n' 'road019: both complete lab scale runs, all metrics/catalogue checks, source audit and 25 units replayed twice; NO_GO'
