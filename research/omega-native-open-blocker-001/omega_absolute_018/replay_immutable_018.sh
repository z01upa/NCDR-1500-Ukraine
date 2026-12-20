#!/usr/bin/env bash
# Historical counts only. LabBuild's standalone proposal is not included.
set -euo pipefail
if (($# != 18)); then
  echo "usage: $0 REPO017 REPO016 REPO015 REPO014 REPO013 REPO012 REPO011 REPO010 REPO009 REPO008 REPO007 REPO006 REPO005 DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIR" >&2
  exit 2
fi
r17=$(realpath "$1"); shift
export OMEGA017_BASE=$(realpath "$1")
p=research/omega-native-open-blocker-001/omega_absolute_017
test "$(git -C "$r17" rev-parse HEAD)" = 712d4f60d86d3ce3b36453929fe5386ffc755605
test "$(sha256sum "$r17/$p/SHA256-MANIFEST.json" | cut -d' ' -f1)" = 9a572042714aba1bce12f256cfdbd84027df3451a405c440baed20c89ab10534
python -B "$r17/$p/public_manifest_017.py" "$r17/$p" --check
log=${17}
mkdir "$log"; log=$(realpath "$log")
bash "$r17/$p/replay_immutable_017.sh" "${@:1:16}" "$log/through017"
export PYTHONDONTWRITEBYTECODE=1
for seed in 307 887; do
  for spec in navigation:19 platform:14 provider:22 road:21 resources:14 atlas:13 integration:12; do
    lane=${spec%:*}; count=${spec##*:}; f="$log/017-$seed-$lane.log"
    (cd "$r17/$p/$lane"; PYTHONHASHSEED=$seed python -B -Werror -m unittest discover -v) >"$f" 2>&1 || { tail -50 "$f" >&2; exit 1; }
    grep -Eq "^Ran $count tests? in " "$f"
    grep -qx OK "$f"
  done
done
echo "1244/1244 in each of two runs, no skips; no live acceptance."
