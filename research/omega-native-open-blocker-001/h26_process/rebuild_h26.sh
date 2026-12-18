#!/usr/bin/env bash
# Offline replay from the already-canonical H23 reference; output is a fresh lab directory.
set -euo pipefail
if [[ $# != 4 ]]; then
  echo "usage: $0 H23_CANONICAL_DIR H22_LOGICAL_DIR H23_CANONICAL_ZIP NEW_WORK_DIR" >&2
  exit 2
fi
B=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
A="$B/../../omega-armageddon"
C=$1 L=$2 Z=$3 O=$4
SOURCE="$C/DUAL-SOURCE.osm"
OLD="$C/DUAL-H6.mp0lab"
CROSS="$C/DUAL-CROSSWALK.private.json"
BIND="$C/DUAL-OCCURRENCES.private.json"
TYPED="$C/H23-RD-TYPED.private.json"
RD="$L/DUAL.NON_DRIVABLE.rdlogical"
READER="$A/factory/tools/NCDR224_INDEPENDENT_VERIFIER.py"
mkdir -- "$O"
python -B "$B/adaptive_parcel.py" "$SOURCE" "$OLD" "$CROSS" "$BIND" "$RD" "$TYPED" "$O/refined" > "$O/ADAPTIVE-PROOF.json"
G="$O/refined/Region.NON_DRIVABLE_FIXTURE.mp0lab"
F="$O/H26.NON_DRIVABLE.MP0.lab"
gs=$(sha256sum "$G" | cut -d' ' -f1)
ds=$(sha256sum "$O/refined/FRESH-S7.private.json" | cut -d' ' -f1)
python -B "$B/mp0_s7_container.py" "$G" "$RD" "$O/refined/FRESH-TYPED.private.json" \
  "$O/refined/FRESH-S7.private.json" "$READER" "$F" --geometry-sha256 "$gs" \
  --manifest-sha256 "$ds" --baseline-typed "$TYPED" --h23-geometry "$OLD" > "$O/INTEGRATED-PROOF.json"
python -B "$B/graph_resource_reissue.py" "$SOURCE" "$Z" "$CROSS" "$TYPED" "$F" "$READER" \
  --compiled-crosswalk "$O/refined/NEW-CROSSWALK.private.json" --compiled-geometry "$G" \
  --private-out "$O/FINAL-CROSSWALK.private.json" > "$O/GRAPH-PROOF.json"
fs=$(sha256sum "$F" | cut -d' ' -f1)
cs=$(sha256sum "$O/FINAL-CROSSWALK.private.json" | cut -d' ' -f1)
python -B "$B/stage_transaction.py" "$Z" "$F" "$O/FINAL-CROSSWALK.private.json" "$O/disabled" \
  --mp0-sha256 "$fs" --crosswalk-sha256 "$cs" > "$O/TRANSACTION.json"
python -B "$B/graph_resource_reissue.py" "$SOURCE" "$Z" "$CROSS" "$TYPED" "$F" "$READER" \
  --compiled-crosswalk "$O/refined/NEW-CROSSWALK.private.json" --compiled-geometry "$G" \
  --new-resource-dir "$O/disabled" > "$O/RESOURCE-PROOF.json"
python -B "$B/rd_spatial_coverage.py" "$F" "$RD" > "$O/RD-SPATIAL-COVERAGE.json"
printf 'Graph %s\nCrosswalk %s\nNO_GO (lab only)\n' "$fs" "$cs"
