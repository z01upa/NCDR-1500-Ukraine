#!/usr/bin/env bash
set -euo pipefail
if [ "$#" -ne 5 ]; then
    echo 'usage: replay_linux_r2d_file_015.sh BASE14 QEMU10 QEMU11 GCC14 TUX_KERNEL' >&2
    exit 2
fi
here=$(cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$here"
python -B -W error -m unittest -v test_linux_r2d_file_015
for seed in 467 881; do
    PYTHONHASHSEED="$seed" python -B -W error "$here/linux_r2d_file_015.py" \
        --repo "$1" --toolchain-root "$2" --comparison-root "$3" \
        --sh4cc-root "$4" --kernel "$5" > "$work/$seed.json"
    cmp "$work/$seed.json" "$here/LINUX-R2D-FILE-015.json"
    printf 'Actual Linux R2D replay seed %s, 4 clean boots, receipt SHA-256 ' "$seed"
    sha256sum "$work/$seed.json" | cut -d ' ' -f 1
done
cmp "$work/467.json" "$work/881.json"
