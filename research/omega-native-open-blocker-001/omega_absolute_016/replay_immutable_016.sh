#!/usr/bin/env bash
# Exact predecessor tests, never a new acceptance result.
set -euo pipefail
if (($# != 16)); then
  echo "usage: $0 REPO015 REPO014 REPO013 REPO012 REPO011 REPO010 REPO009 REPO008 REPO007 REPO006 REPO005 DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIR" >&2
  exit 2
fi
r15=$(realpath "$1"); shift
p=research/omega-native-open-blocker-001/omega_absolute_015
test "$(git -C "$r15" rev-parse HEAD)" = 1d0c3bd4f7d58ca0e9b35afd0eaf8d378a296880
test "$(sha256sum "$r15/$p/SHA256-MANIFEST.json" | cut -d' ' -f1)" = fea005ff2a40fd0313db2f5a38df633b78fbf8008e06d7f88e82e5068c7ca147
python -B "$r15/$p/public_manifest_015.py" "$r15/$p" --check
log=${15}
mkdir "$log"
log=$(realpath "$log")
bash "$r15/$p/replay_immutable_015.sh" "${@:1:14}" "$log/through015"
export PYTHONDONTWRITEBYTECODE=1
for seed in 181 947; do
  for spec in navigation:10 system:9 road:16 resources:11 atlas:10 integration:20; do
    lane=${spec%:*}; count=${spec##*:}; f="$log/015-$seed-$lane.log"
    (cd "$r15/$p/$lane"; PYTHONHASHSEED=$seed python -B -Werror -m unittest discover -v) >"$f" 2>&1 || { tail -50 "$f" >&2; exit 1; }
    grep -Eq "^Ran $count tests? in " "$f"
    grep -qx OK "$f"
  done
done
echo "1033/1033 in each of two runs, no skips; no live acceptance."
