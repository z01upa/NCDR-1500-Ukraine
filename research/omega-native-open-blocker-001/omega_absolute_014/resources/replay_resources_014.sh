#!/usr/bin/env bash
# Reproduce synthetic resource wire and scoped native reader evidence. No ISO.
set -euo pipefail
if [ "$#" != 4 ]; then
  echo "usage: replay_resources_014.sh REPO MODULES HELD_H26 NEW_PRIVATE_DIRECTORY" >&2
  exit 2
fi
D=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
R=$(CDPATH= cd -- "$1" && pwd)
M=$(CDPATH= cd -- "$2" && pwd)
H=$(CDPATH= cd -- "$3" && pwd)
PY=${PYTHON:-python3.12}
T=$4
mkdir -m 700 -- "$T"
T=$(CDPATH= cd -- "$T" && pwd)
G=879db5c8a0065c3e00205248c2755171c9df3ec872432e1a8954ed7fd04f153e
(
  cd "$D"
  sha256sum -c SHA256-RESOURCES-014.txt
  OMEGA014_REPO="$R" "$PY" -B -Werror -m unittest -v test_s8_evidence_014 test_corners_wire_014
)
for seed in 239 577; do
  mkdir -m 700 -- "$T/$seed"
  (
    cd "$T/$seed"
    export PYTHONHASHSEED="$seed"
    "$PY" -B "$D/s8_evidence_014.py" build --repo "$R" --modules "$M" --held "$H" \
      --out survey.NON_DRIVABLE.s8 > survey.json
    "$PY" -B "$D/corners_wire_014.py" --repo "$R" --modules "$M" \
      --out corners.NON_DRIVABLE.corners > corners.json
    lookup() {
      "$PY" -B "$D/s8_evidence_014.py" lookup --repo "$R" --out survey.NON_DRIVABLE.s8 --graph-sha256 "$G" "$@"
    }
    lookup --city 10 --rd 0 --number 100 > local-query.json
    lookup --city 11 --rd 1 --number 100 > other-city-query.json
    lookup --city 10 --rd 0 --number 502 > unwitnessed-gap-query.json
    "$PY" -B - > queries.json <<'PYTHON'
import json
from pathlib import Path
names=("local-query","other-city-query","unwitnessed-gap-query")
print(json.dumps({k:json.loads(Path(k+".json").read_bytes()) for k in names},sort_keys=True,indent=2))
PYTHON
    cmp survey.json survey.NON_DRIVABLE.s8/RECEIPT.json
    cmp corners.json corners.NON_DRIVABLE.corners/RECEIPT.json
    cmp survey.json "$D/S8-EVIDENCE-014.RECEIPT.json"
    cmp corners.json "$D/CORNERS-WIRE-014.RECEIPT.json"
    cmp queries.json "$D/RESOURCE-QUERIES-014.json"
  )
done
diff -qr "$T/239" "$T/577"
(
  cd "$T/239"
  sha256sum survey.json corners.json queries.json
)
