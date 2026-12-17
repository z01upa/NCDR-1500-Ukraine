#!/bin/bash
set -euo pipefail
export PYTHON=${PYTHON:-python3.12}
: "${SOURCE:?}" "${STAGE:?}" "${CANDIDATE:?}" "${ADDRESS_LAB:?}"
common=(--source "$SOURCE" --source-sha256 b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52
  --bbox -180 -90 180 90 --budget 48000
  --confluence-receipt-sha256 782a76306b69be6e7553af6a4fe1e317e318b391be2fef2776eb5b35e34cd707
  --confluence-sha256 06662bc79627bccfbe8d4d844ea69f7d461d014b2dbff00d443fa1b415c97cc1
  --address-lab "$ADDRESS_LAB" --address-lab-sha256 94cc87e846c841f42f61166c36e45c3ef1aba7deadf3a5d94070b010d26badd8)
if [[ -n "${FEA_LAB:-}" ]]; then common+=(--fea-lab "$FEA_LAB"); fi
if [[ -n "${PAIR_LAB:-}" ]]; then common+=(--pair-lab "$PAIR_LAB" --pair-lab-sha256 564a7cbcd04a5b9b8e984a40ca7cc74073b252aa8e8917d447af7fa02aeda0f5); fi
mode=$1; shift
case "$mode" in
  confluence-resource-stage|confluence-resource-verify) exec ./factory.sh lab-region "$mode" "$STAGE" --city-base "$CANDIDATE" "${common[@]}" "$@";;
  confluence-city-acceptance) exec ./factory.sh lab-region "$mode" "$CANDIDATE" --resource-stage "$STAGE" --geometry-base "${GEOMETRY:?}" --geometry-receipt-sha256 be2bd1307df9413e154c5d3021f168ed50903332334d17eeeb1ee12b4133c3fc "${common[@]}" "$@";;
  *) exit 2;;
esac
