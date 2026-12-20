#!/usr/bin/env bash
# Regression is not live OEM acceptance.
set -euo pipefail
if (($# != 17)); then
  echo "usage: $0 REPO016 REPO015 REPO014 REPO013 REPO012 REPO011 REPO010 REPO009 REPO008 REPO007 REPO006 REPO005 DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIR" >&2
  exit 2
fi
r16=$(realpath "$1"); shift
export OMEGA016_BASE=$(realpath "$1")
p=research/omega-native-open-blocker-001/omega_absolute_016
test "$(git -C "$r16" rev-parse HEAD)" = ee85fdb6b2f02438f717166de725df54c5fe9ee6
test "$(sha256sum "$r16/$p/SHA256-MANIFEST.json" | cut -d' ' -f1)" = 907cb731f26af07572c8e93551ecafde133149597ad35e197cfaefd9849145b2
python -B "$r16/$p/public_manifest_016.py" "$r16/$p" --check
log=${16}; mkdir "$log"; log=$(realpath "$log")
bash "$r16/$p/replay_immutable_016.sh" "${@:1:15}" "$log/through016"
export PYTHONDONTWRITEBYTECODE=1
for seed in 227 743; do
  for spec in navigation:16 platform:11 provider:12 road:21 resources:12 atlas:11 integration:13; do
    lane=${spec%:*}; count=${spec##*:}; f="$log/016-$seed-$lane.log"
    (cd "$r16/$p/$lane"; PYTHONHASHSEED=$seed python -B -Werror -m unittest discover -v) >"$f" 2>&1 || { tail -50 "$f" >&2; exit 1; }
    grep -Eq "^Ran $count tests? in " "$f"
    grep -qx OK "$f"
  done
done
echo "1129/1129 in each of two runs, no skips; no live acceptance."
