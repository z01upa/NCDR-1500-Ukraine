#!/usr/bin/env bash
set -euo pipefail
if (($# != 20)); then
  echo "usage: $0 REPO019 REPO018 REPO017 REPO016 REPO015 REPO014 REPO013 REPO012 REPO011 REPO010 REPO009 REPO008 REPO007 REPO006 REPO005 DECODED ROM-REF BNL-REF MF002-ZIP NEW-LOGS" >&2
  exit 2
fi
r19=$(realpath "$1"); shift
p=research/omega-native-open-blocker-001/omega_absolute_019
test "$(git -C "$r19" rev-parse HEAD)" = 26a78bd6ee778a40bc06dcc0321feec9a4462370
test "$(sha256sum "$r19/$p/SHA256-MANIFEST.json" | cut -d' ' -f1)" = 24d9d86af39d1eade549b0ac86e36e99d2533a8b62ff2287787cdfebd2e4b0db
python -B "$r19/$p/public_manifest_019.py" "$r19/$p" --check
log=${19}; mkdir "$log"; log=$(realpath "$log")
bash "$r19/$p/replay_immutable_019.sh" "${@:1:18}" "$log/through019"
bash "$r19/$p/regression/replay_new_units_019.sh" "$1" "$2" "$3" "$log/units019"
echo "1480/1480 twice; OMEGA 020 CLI and hardware checks are separate."
