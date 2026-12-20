#!/usr/bin/env bash
set -euo pipefail
if (($# != 15)); then
  echo "usage: $0 REPO014 REPO013 REPO012 REPO011 REPO010 REPO009 REPO008 REPO007 REPO006 REPO005 DECODED_ROM ROM_REFERENCE BNL_REFERENCE MF002_ARCHIVE NEW_LOG_DIR" >&2
  exit 2
fi
r14=$(realpath "$1"); shift
log=${14}; mkdir "$log"; log=$(realpath "$log")
p=research/omega-native-open-blocker-001/omega_absolute_014
test "$(git -C "$r14" rev-parse HEAD)" = 7ca5eeff19c899cbe3550819282d80dbee7473d6
test "$(sha256sum "$r14/$p/SHA256-MANIFEST.json" | cut -d' ' -f1)" = ddbdaa6abbf04d01a231653c5e6a4d9f78bca3f37f40004a19247ff5def7a655
python -B "$r14/$p/public_manifest_014.py" "$r14/$p" --check
bash "$r14/$p/replay_immutable_014.sh" "${@:1:13}" "$log/through014"
export PYTHONDONTWRITEBYTECODE=1
for seed in 111 619; do
  for spec in sh4:8 sh4_c_abi:6 storage:9 road:28 resources:26 navigation:8 integration:19; do
    dir=${spec%:*}; n=${spec##*:}; f="$log/014-$seed-$dir.log"
    (cd "$r14/$p/$dir"; PYTHONHASHSEED=$seed python -B -Werror -m unittest discover -v) >"$f" 2>&1 || { tail -50 "$f" >&2; exit 1; }
    grep -Eq "^Ran $n tests? in " "$f"; grep -qx OK "$f"
  done
done
echo "957/957 in each of two runs, no skips; no live acceptance."
