#!/usr/bin/env bash
# Reproduce 711 inherited tests per run. No media and no live acceptance claim.
set -euo pipefail
if (($# != 12)); then
 echo "usage: $0 REPO011 REPO010 REPO009 REPO008 REPO007 REPO006 REPO005 DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIR" >&2
 exit 2
fi
r11=$(realpath "$1"); shift
r10=$1; r9=$2; r8=$3; r7=$4; r6=$5; r5=$6; rs=$7; rr=$8; br=$9; ar=${10}; mkdir "${11}"; log=$(realpath "${11}")
p=research/omega-native-open-blocker-001/omega_absolute_011
test "$(git -C "$r11" rev-parse HEAD)" = f3811485a3f76977114d70ed045037f89980812b
test "$(sha256sum "$r11/$p/SHA256-MANIFEST.json" | cut -d' ' -f1)" = 99716dcbc2a3e57ac93b7b12fd4f8fab6a88e2cdebbb65d2a8b0706cff7b5547
python -B "$r11/$p/public_manifest_011.py" "$r11/$p" --check
bash "$r11/$p/replay_immutable_011.sh" "$r10" "$r9" "$r8" "$r7" "$r6" "$r5" "$rs" "$rr" "$br" "$ar" "$log/through011"
export PYTHONDONTWRITEBYTECODE=1
for seed in 111 619; do
  for lane in sh4:7 atlas:12 navigation:8 road:11 resources:13 integration:10; do
    dir=${lane%:*}; n=${lane##*:}; f="$log/011-$seed-$dir.log"
    (cd "$r11/$p/$dir"; PYTHONHASHSEED=$seed python -B -Werror -m unittest discover -v) >"$f" 2>&1 || { tail -50 "$f"; exit 1; }
    grep -Eq "^Ran $n tests? in " "$f"; grep -qx OK "$f"
  done
done
echo '711/711 in each of two runs, no skips; no live acceptance.'
