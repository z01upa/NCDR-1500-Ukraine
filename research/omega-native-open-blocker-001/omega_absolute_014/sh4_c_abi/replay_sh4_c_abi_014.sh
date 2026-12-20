#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
if [ "$#" -ne 3 ]; then
    printf 'Usage: %s ABSOLUTE_BASE_TOOLS ABSOLUTE_COMPARISON_TOOLS ABSOLUTE_CC_ROOT\n' "$0" >&2
    exit 2
fi
case $1:$2:$3 in /*:/*:/*) ;; *) echo 'all toolchain paths must be absolute' >&2; exit 2;; esac
cd -- "$(dirname -- "$0")"
sha256sum -c SHA256-SH4-C-ABI-014.txt
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
for seed in 612 1009; do
    PYTHONHASHSEED=$seed python -B -W error -m unittest -v test_sh4_c_abi_014
    PYTHONHASHSEED=$seed python -B -W error sh4_c_abi_014.py --toolchain-root "$1" \
        --comparison-root "$2" --cc-root "$3" --require-full-match > "$work/abi-$seed.json"
    cmp "$work/abi-$seed.json" SH4-C-ABI-COMPARISON-014.json
    printf 'Matched GNU C ABI receipt at PYTHONHASHSEED=%s\n' "$seed"
done
cmp "$work/abi-612.json" "$work/abi-1009.json"
