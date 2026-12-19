#!/usr/bin/env bash
# Replays all 447 pinned tests twice. No CE/Atlas/physical acceptance claims.
set -euo pipefail
if (($# != 8)); then
  echo "usage: $0 CHECKOUT007 CHECKOUT006 CHECKOUT005 DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIRECTORY" >&2; exit 2
fi
r7=$(realpath "$1"); r6=$(realpath "$2"); r5=$(realpath "$3")
decoded=$(realpath "$4"); rr=$(realpath "$5"); br=$(realpath "$6")
archive=$(realpath "$7"); mkdir "$8"; logs=$(realpath "$8")
p=research/omega-native-open-blocker-001
[[ $(git -C "$r7" rev-parse HEAD) == 547ae45cc486e1aa4175e2dacd371287b5d22064 ]]
[[ $(git -C "$r6" rev-parse HEAD) == 2875b66de35029b05fa3d7714e6a9797087bbc90 ]]
[[ $(git -C "$r5" rev-parse HEAD) == 8d6a884638d8426c2827a63d80ef1a1646106bfc ]]
export MF007_REPO="$r6" MF007_TEST_REPO="$r7" MF006_REPO="$r5" PYTHONDONTWRITEBYTECODE=1
pack() { python -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "$@"; }
packet="$decoded/packets/00415_8d1fbcd8.bin"
export MF006_ROM_TEST_INPUTS=$(pack "$decoded/addressed_image.bin" "$decoded/address_map.json" "$packet" "$r7/$p/genesis_003/alternative.json")
export MF007_ROM_REFERENCE_INPUTS=$(pack "$r6/$p/omega_absolute_006/ROM-REFERENCE.json" "$rr/rom-file-first64.reference" "$packet")
export MF006_CAPTURE_INTEROP_INPUTS=$(pack "$r5" "$rr" "$br" "$r6/$p/omega_absolute_006/BENELUX-P80-REFERENCE.json")
run() {
  local dest=$1 expected=$2 dir=$3
  (cd "$dir" && python -B -m unittest discover -v) >"$dest" 2>&1 || { tail -80 "$dest" >&2; return 1; }
  grep -Eq "^Ran $expected tests? in " "$dest"
  grep -qx 'OK' "$dest"
}
for seed in 111 619; do
  export PYTHONHASHSEED="$seed"
  here="$r7/$p/omega_absolute_007"
  run "$logs/007-$seed-root.log" 9 "$here"
  for spec in address-navigation:10 emulation:10 graph-atlas:27 integration:17 native-rom:24 subsystem:8; do
    d=${spec%:*}; c=${spec#*:}
    run "$logs/007-$seed-$d.log" "$c" "$here/$d"
  done
  run "$logs/006-$seed.log" 125 "$r6/$p/omega_absolute_006"
done
python -B "$r6/$p/omega_absolute_006/replay_baseline.py" --repo "$r5" --archive "$archive" --addressed-rom "$decoded/addressed_image.bin" --log-dir "$logs/prior" >"$logs/older.json"
echo 'OMEGA 007: 105; OMEGA 006: 125; older: 217 per cycle if nested gate passes.'
