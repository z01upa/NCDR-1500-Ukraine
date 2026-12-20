#!/usr/bin/env bash
# Preserve the immutable accepted historical unit population. Separate from LabBuild.
set -euo pipefail
if (($# != 19)); then
  echo "usage: $0 REPO018 REPO017 REPO016 REPO015 REPO014 REPO013 REPO012 REPO011 REPO010 REPO009 REPO008 REPO007 REPO006 REPO005 DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIR" >&2
  exit 2
fi
r18=$(realpath "$1"); shift
export OMEGA018_BASE=$(realpath "$1")
export OMEGA018_BASE17="$OMEGA018_BASE"
export OMEGA018_BASE16=$(realpath "$2")
p=research/omega-native-open-blocker-001/omega_absolute_018
test "$(git -C "$r18" rev-parse HEAD)" = d5d0c757b608987c272a46f439a170fe76117e85
test "$(sha256sum "$r18/$p/SHA256-MANIFEST.json" | cut -d' ' -f1)" = 2da1337d368ad7cfda81341d1832749a528b723d66b04890f3387f6a4473e7e0
python -B "$r18/$p/public_manifest_018.py" "$r18/$p" --check
log=${18}; mkdir "$log"; log=$(realpath "$log")
bash "$r18/$p/replay_immutable_018.sh" "${@:1:17}" "$log/through018"
export PYTHONDONTWRITEBYTECODE=1
for seed in 347 929; do
  for spec in navigation:28 platform:15 provider:26 road:21 resources:20 integration:13; do
    lane=${spec%:*}; count=${spec##*:}; f="$log/018-$seed-$lane.log"
    (cd "$r18/$p/$lane"; PYTHONHASHSEED=$seed python -B -Werror -m unittest discover -v) >"$f" 2>&1 || { tail -50 "$f" >&2; exit 1; }
    grep -Eq "^Ran $count tests? in " "$f"
    grep -qx OK "$f"
  done
done
echo "1367/1367 in each of two runs, no skips; no live acceptance."
