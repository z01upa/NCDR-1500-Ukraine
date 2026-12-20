#!/usr/bin/env bash
# Replays OMEGA 013 and all pinned earlier modules twice, without release claims.
set -euo pipefail
if (($# != 14)); then
  echo "usage: $0 REPO013 REPO012 REPO011 REPO010 REPO009 REPO008 REPO007 REPO006 REPO005 DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIR" >&2
  exit 2
fi
r13=$(realpath "$1"); shift
log=${13}; mkdir "$log"; log=$(realpath "$log")
p=research/omega-native-open-blocker-001/omega_absolute_013
test "$(git -C "$r13" rev-parse HEAD)" = 288cf80cd6c202a3af82839ab9ba3f97dd750842
test "$(sha256sum "$r13/$p/SHA256-MANIFEST.json" | cut -d' ' -f1)" = 117f258a5ff7524ad10344df6debc21e323c3347b5393e846fafc92f09729726
python -B "$r13/$p/public_manifest_013.py" "$r13/$p" --check
bash "$r13/$p/replay_immutable_013.sh" "${@:1:12}" "$log/through013"
export PYTHONDONTWRITEBYTECODE=1
for seed in 111 619; do
  for lane in sh4:12 storage:6 road:11 resources:21 navigation:8 integration:14; do
    dir=${lane%:*}; n=${lane##*:}; f="$log/013-$seed-$dir.log"
    (cd "$r13/$p/$dir"; PYTHONHASHSEED=$seed python -B -Werror -m unittest discover -v) >"$f" 2>&1 || { tail -50 "$f" >&2; exit 1; }
    grep -Eq "^Ran $n tests? in " "$f"; grep -qx OK "$f"
  done
done
echo "853/853 in each of two runs, no skips; no live acceptance."
