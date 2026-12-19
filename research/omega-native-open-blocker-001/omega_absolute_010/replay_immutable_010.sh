#!/usr/bin/env bash
# Reproduce 590 inherited checks per seed; does not boot CE or emit media.
set -euo pipefail
if (($# != 10)); then
 echo "usage: $0 REPO009 REPO008 REPO007 REPO006 REPO005 DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIR" >&2
 exit 2
fi
r9=$(realpath "$1"); shift
r8=$(realpath "$1"); shift
r7=$1; r6=$2; r5=$3; rs=$4; rr=$5; br=$6; ar=$7; mkdir "$8"; log=$(realpath "$8")
p=research/omega-native-open-blocker-001/omega_absolute_009
test "$(git -C "$r9" rev-parse HEAD)" = 8768613593da0e81b8aa71d5d656eb06712d28c3
test "$(sha256sum "$r9/$p/SHA256-MANIFEST.json" | cut -d' ' -f1)" = e44a79e925909ce08bdde959c798cb220e83631ba87c1da3fd400ff8407516bb
python -B "$r9/$p/public_manifest_009.py" "$r9/$p" --check
bash "$r9/$p/replay_immutable_009.sh" "$r8" "$r7" "$r6" "$r5" "$rs" "$rr" "$br" "$ar" "$log/through009"
export OMEGA009_REPO="$r8" PYTHONDONTWRITEBYTECODE=1
for seed in 111 619; do
  export PYTHONHASHSEED="$seed"
  for lane in atlas:8 navigation:9 release-engineering:16 resource-chain:12 resource-turns:5 road-semantics:10 system-storage:7; do
    d=${lane%:*}; n=${lane##*:}; file="$log/009-$seed-$d.log"
    (cd "$r9/$p/$d" && python -B -Werror -m unittest discover -v) >"$file" 2>&1 || { tail -80 "$file" >&2; exit 1; }
    grep -Eq "^Ran $n tests? in " "$file"
    grep -qx 'OK' "$file"
  done
done
echo "590/590 in each of two runs, no skips; not live acceptance."
