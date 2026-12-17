#!/bin/bash
set -euo pipefail
export PYTHON=${PYTHON:-python3.12}
./factory.sh lab-region confluence-transport-audit "${CANDIDATE:?candidate directory}" \
 --source "${SOURCE:?OSM XML}" --source-sha256 b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52 \
 --bbox -180 -90 180 90 --budget 48000 \
 --geometry-base "${GEOMETRY:?geometry directory}" --geometry-receipt-sha256 be2bd1307df9413e154c5d3021f168ed50903332334d17eeeb1ee12b4133c3fc \
 --confluence-receipt-sha256 782a76306b69be6e7553af6a4fe1e317e318b391be2fef2776eb5b35e34cd707 \
 --confluence-sha256 06662bc79627bccfbe8d4d844ea69f7d461d014b2dbff00d443fa1b415c97cc1 "$@"
