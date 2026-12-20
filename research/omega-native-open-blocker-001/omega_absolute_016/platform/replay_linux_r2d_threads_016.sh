#!/usr/bin/env bash
set -euo pipefail
if [[ $# -ne 5 ]]; then
    echo 'usage: replay_linux_r2d_threads_016.sh BASE15 QEMU10 QEMU11 GCC14 TUX_KERNEL' >&2
    exit 2
fi
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d -t o16-thread-replay-XXXXXXXX)"
trap 'rm -rf -- "$tmp"' EXIT
for seed in 419 863; do
    mkdir "$tmp/$seed"
    (
        cd "$tmp/$seed"
        PYTHONHASHSEED="$seed" python3 -B -W error "$here/linux_r2d_threads_016.py" \
          --repo "$1" --toolchain-root "$2" --comparison-root "$3" --sh4cc-root "$4" \
          --kernel "$5" > witness.json
    )
    cmp "$tmp/$seed/witness.json" "$here/LINUX-R2D-THREADS-016.json"
    printf 'seed=%s fresh_qemu=4 receipt=' "$seed"
    sha256sum "$tmp/$seed/witness.json" | cut -d' ' -f1
done
cmp "$tmp/419/witness.json" "$tmp/863/witness.json"
(cd "$here" && python3 -B -W error -m unittest -v test_linux_r2d_threads_016)
