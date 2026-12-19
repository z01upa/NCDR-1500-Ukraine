#!/usr/bin/env bash
# Rerun the 523 frozen tests, without changing historical revisions or producing media.
set -euo pipefail
if (($# != 9)); then
 echo "usage: $0 REPO008 REPO007 REPO006 REPO005 DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIRECTORY" >&2; exit 2
fi
r8=$(realpath "$1"); shift
r7=$1; r6=$2; r5=$3; rs=$4; rr=$5; br=$6; ar=$7; mkdir "$8"; log=$(realpath "$8")
p=research/omega-native-open-blocker-001/omega_absolute_008
test "$(git -C "$r8" rev-parse HEAD)" = bb77e78e59eed93179345b1d4cd2a11f5c69a387
test "$(sha256sum "$r8/$p/SHA256-MANIFEST.json" | cut -d' ' -f1)" = 978bee01d0ba2b81a94bbd49b21ec2fd64a7b77ad4e3ebd3ac2da14c5de7558b
python -B "$r8/$p/public_manifest_008.py" "$r8/$p" --check
bash "$r8/$p/replay_pinned_regressions_008.sh" "$r7" "$r6" "$r5" "$rs" "$rr" "$br" "$ar" "$log/under008"
export OMEGA007_REPO="$(realpath "$r7")" OMEGA008_BASE_REPO="$r8" PYTHONDONTWRITEBYTECODE=1
for seed in 111 619; do
  export PYTHONHASHSEED="$seed"
  for s in .:4 address-resources:7 atlas:10 large-graph:9 media-intervals:7 navigation:18 release-engineering:14 system-storage:7; do
    d=${s%:*}; n=${s##*:}; f="$log/008-$seed-${d/./root}.log"
    (cd "$r8/$p/$d" && python -B -Werror -m unittest discover -v) > "$f" 2>&1 || { tail -60 "$f" >&2; exit 1; }
    grep -Eq "^Ran $n tests? in " "$f"; grep -qx OK "$f"
  done
done
echo "523/523 in each of two runs, no skips; no live acceptance claim."
