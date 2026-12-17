#!/bin/bash
set -eu
d=${DATA:?path to the pinned MEGAPOLIS extracts and base builds}
out=${OUTPUT:?directory for experiment receipts}
mkdir -p "$out"
case $1 in
70) geometry=$d/metropolis/Envelope.GEOMETRY_ONLY; g=7d2a8878ac115c152e6ff705b96bc4ff3b19e26e4a7188d4a88d5f07c1a53c7d; m=8d4454a3fe0d4d6303cb6c2af9afb56612bd9df00463c30bcbe4a520b595df0d; budget=8000;;
98) geometry=$d/megapolis/Kharkiv98.GEOMETRY_ONLY; g=f52d3022af6987b1d4acbfb5e3e8a4358249e26dd867fcaded61ed980bf9d7e3; m=8fab171b00be739b15702f784d5418b096ae54e844f02f68850e526cb999ee7e; budget=48000;;
*) echo "Expected block count 70 or 98" >&2; exit 2;;
esac
PYTHON=${PYTHON:-python3.12} ./factory.sh lab-region "confluence-$2" "$out/${3:-Kharkiv$1}.CONFLUENCE_LAB_ONLY" --source "$d/envelope-control/envelope.CIVIL_ONLY.osm" --source-sha256 b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52 --bbox 36.1055541 49.8784822 36.4554864 50.1047533 --budget "$budget" --geometry-base "$geometry" --geometry-sha256 "$g" --metric-base "$d/megapolis/Kharkiv$1.METRIC_LAB_ONLY" --metric-sha256 "$m"
