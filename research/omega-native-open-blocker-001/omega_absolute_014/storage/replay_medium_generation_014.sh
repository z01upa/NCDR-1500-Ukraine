#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail
if [[ "$#" != 5 ]]; then
  echo 'usage: replay_medium_generation_014.sh OMEGA013_REPO ORIGINAL_CD_7184 QEMU10_ROOT GCC14_ROOT QEMU11_ROOT' >&2
  exit 64
fi
d="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
logs="$(mktemp -d)"
trap 'rm -rf -- "$logs"' EXIT
for seed in 149 311; do
  PYTHONHASHSEED="$seed" python3 -B "$d/medium_generation_014.py" --repo "$1" --original "$2" \
    --toolchain-root "$3" --sh4cc-root "$4" --comparison-root "$5" > "$logs/$seed.json"
done
cmp "$logs/149.json" "$logs/311.json"
cmp "$logs/149.json" "$d/OPTICAL-MEDIA-GENERATION-014.json"
if python3 -B "$d/medium_generation_014.py" --repo "$1" --original "$d/media_epoch_014.h" \
    --toolchain-root "$3" --sh4cc-root "$4" --comparison-root "$5" > "$logs/negative" 2> "$logs/negative.stder"; then
  echo 'Different source unexpectedly accepted' >&2
  exit 1
fi
test ! -s "$logs/negative"
grep -Fq 'not the exact authorized original' "$logs/negative.stder"
python3 -B -Werror -m unittest discover -s "$d" -p 'test_medium_generation_014.py'
(cd -- "$d" && sha256sum -c SHA256-STORAGE-014.txt)
