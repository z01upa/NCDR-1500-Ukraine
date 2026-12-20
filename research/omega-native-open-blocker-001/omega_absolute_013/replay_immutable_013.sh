#!/usr/bin/env bash
# Reproduce 781 inherited tests per run. No media and no live acceptance claim.
set -euo pipefail
if (($# != 13)); then
 echo "usage: $0 REPO012 REPO011 REPO010 REPO009 REPO008 REPO007 REPO006 REPO005 DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIR" >&2
 exit 2
fi
r12=$(realpath "$1"); shift
r11=$1; r10=$2; r9=$3; r8=$4; r7=$5; r6=$6; r5=$7; rs=$8; rr=$9; br=${10}; ar=${11}; mkdir "${12}"; log=$(realpath "${12}")
p=research/omega-native-open-blocker-001/omega_absolute_012
test "$(git -C "$r12" rev-parse HEAD)" = ba7a065e29b121d5e3042fecd96a658ebe558119
test "$(sha256sum "$r12/$p/SHA256-MANIFEST.json" | cut -d' ' -f1)" = 94d2a11717667892c38f1a6f9073b6a5da4cba8f5fe828372a78592f97ac086a
python -B "$r12/$p/public_manifest_012.py" "$r12/$p" --check
bash "$r12/$p/replay_immutable_012.sh" "$r11" "$r10" "$r9" "$r8" "$r7" "$r6" "$r5" "$rs" "$rr" "$br" "$ar" "$log/through012"
export PYTHONDONTWRITEBYTECODE=1
for seed in 111 619; do
  for lane in sh4:12 atlas:12 navigation:13 road:6 resources:15 integration:12; do
    dir=${lane%:*}; n=${lane##*:}; f="$log/012-$seed-$dir.log"
    (cd "$r12/$p/$dir"; PYTHONHASHSEED=$seed python -B -Werror -m unittest discover -v) >"$f" 2>&1 || { tail -50 "$f"; exit 1; }
    grep -Eq "^Ran $n tests? in " "$f"; grep -qx OK "$f"
  done
done
echo '781/781 in each of two runs, no skips; no live acceptance.'
