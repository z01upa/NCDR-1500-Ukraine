#!/usr/bin/env bash
# Reproduce 650 inherited tests per seed; no media and no live acceptance claim.
set -euo pipefail
if (($# != 11)); then
 echo "usage: $0 REPO010 REPO009 REPO008 REPO007 REPO006 REPO005 DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIR" >&2
 exit 2
fi
r10=$(realpath "$1"); shift
r9=$1; r8=$2; r7=$3; r6=$4; r5=$5; rs=$6; rr=$7; br=$8; ar=$9; mkdir "${10}"; log=$(realpath "${10}")
p=research/omega-native-open-blocker-001/omega_absolute_010
test "$(git -C "$r10" rev-parse HEAD)" = 8f8da17b0b6a5df0e9b2c189e4860fc991714601
test "$(sha256sum "$r10/$p/SHA256-MANIFEST.json" | cut -d' ' -f1)" = 5471c8bd266d0e96fb37442ddb679c369f6c208e08f23b31b832f5d48c53684c
python -B "$r10/$p/public_manifest_010.py" "$r10/$p" --check
bash "$r10/$p/replay_immutable_010.sh" "$r9" "$r8" "$r7" "$r6" "$r5" "$rs" "$rr" "$br" "$ar" "$log/through010"
export PYTHONDONTWRITEBYTECODE=1
for seed in 111 619; do
  for lane in mp0-s10:12 address-resources:17 atlas-storage:9 navigation:13 release-engineering:9; do
    dir=${lane%:*}; n=${lane##*:}; f="$log/010-$seed-$dir.log"
    (cd "$r10/$p/$dir"; PYTHONHASHSEED=$seed python -B -Werror -m unittest discover -v) >"$f" 2>&1 || { tail -50 "$f"; exit 1; }
    grep -Eq "^Ran $n tests? in " "$f"; grep -qx OK "$f"
  done
done
echo '650/650 in each of two runs, no skips; no live acceptance.'
