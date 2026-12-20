#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
if [ "$#" -ne 2 ]; then
    printf 'Usage: %s ABSOLUTE_BASE_TOOLCHAIN ABSOLUTE_COMPARISON_TOOLCHAIN\n' "$0" >&2
    exit 2
fi
case $1:$2 in /*:/*) ;; *) echo 'toolchain paths must be absolute' >&2; exit 2;; esac
cd -- "$(dirname -- "$0")"
sha256sum -c SHA256-SH4-013.txt
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
for seed in 31 607; do
    PYTHONHASHSEED=$seed python -B -W error -m unittest -v test_sh4_fpu_013
    for runner_profile in 'sh4_fpu_013.py FPU' 'sh4_fpu_banks_013.py FPU-BANKS'; do
        runner=${runner_profile% *}
        profile=${runner_profile#* }
        PYTHONHASHSEED=$seed python -B -W error "$runner" --toolchain-root "$1" \
            --require-full-match > "$work/$profile-CONFORMANCE-$seed.json"
        PYTHONHASHSEED=$seed python -B -W error "$runner" --toolchain-root "$1" \
            --comparison-root "$2" --require-full-match > "$work/$profile-COMPARISON-$seed.json"
        for case_name in CONFORMANCE COMPARISON; do
            cmp "$work/$profile-$case_name-$seed.json" "$profile-$case_name-013.json"
            echo "matched $profile/$case_name, seed $seed"
        done
    done
done
