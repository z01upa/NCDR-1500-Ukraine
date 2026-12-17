#!/bin/bash
set -eu
tree=${TREE:?path to the portable MAP FACTORY}
o=${OUTPUT:?directory for experiment receipts}
g=${GEOMETRY:?path to the pinned Boundary.GEOMETRY_ONLY directory}
s=${SOURCE:?path to the pinned source OSM XML}
mkdir -p "$o"
o=$(cd "$o" && pwd)
g=$(cd "$g" && pwd)
s=$(cd "$(dirname "$s")" && pwd)/$(basename "$s")
cd "$tree"
export PYTHON="${PYTHON:-python3.12}"
args=(--source "$s" --source-sha256 b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52 --bbox -180 -90 180 90 --budget 48000 --geometry-base "$g" --geometry-sha256 e3c9f125d8ed2df04c9d146b2b68b9889cd6edb271bd7b6c5b7686807fdc9c9b)
metric=$o/Boundary.METRIC_LAB_ONLY
./factory.sh lab-region metric-build "$metric" "${args[@]}" --resume > "$o/boundary.metric.json"
mpin=$(sha256sum "$metric/Region.metric.NON_DRIVABLE_FIXTURE.mp0lab"|cut -d' ' -f1)
args+=(--metric-base "$metric" --metric-sha256 "$mpin")
./factory.sh lab-region confluence-build "$o/Boundary.CONFLUENCE_LAB_ONLY" "${args[@]}" --resume > "$o/boundary.confluence.json"
./factory.sh lab-region confluence-verify "$o/Boundary.CONFLUENCE_LAB_ONLY" "${args[@]}" > "$o/boundary.verify.json"
cmp "$o/boundary.confluence.json" "$o/boundary.verify.json"
