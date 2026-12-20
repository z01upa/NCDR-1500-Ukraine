#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
if [ "$#" -ne 2 ]; then
    printf 'Usage: %s ABSOLUTE_BASE_TOOLCHAIN ABSOLUTE_COMPARISON_TOOLCHAIN\n' "$0" >&2
    exit 2
fi
case $1:$2 in /*:/*) ;; *) echo 'toolchain paths must be absolute' >&2; exit 2;; esac
cd -- "$(dirname -- "$0")"
sha256sum -c SHA256-SH4-014.txt
scratch=$(mktemp -d)
trap 'rm -r -- "$scratch"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
for seed in 487 881; do
    PYTHONHASHSEED=$seed python -B -W error -m unittest -v test_sh4_context_014
    PYTHONHASHSEED=$seed python -B -W error sh4_context_014.py \
        --toolchain-root "$1" --comparison-root "$2" --require-full-match \
        > "$scratch/context-$seed.json"
    cmp "$scratch/context-$seed.json" SH4-CONTEXT-COMPARISON-014.json
    printf 'Matched 014 context receipt, PYTHONHASHSEED=%s\n' "$seed"
done
cmp "$scratch/context-487.json" "$scratch/context-881.json"
