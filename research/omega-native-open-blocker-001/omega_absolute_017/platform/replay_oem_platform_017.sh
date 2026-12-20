#!/usr/bin/env bash
set -euo pipefail
if (($# != 3)); then
  echo "usage: $0 BASE016 QEMU_10_ROOT QEMU_11_ROOT" >&2
  exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
base=$(realpath "$1")
old=$(realpath "$2")
new=$(realpath "$3")
p=${PYTHON:-python3}
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
for seed in 421 863; do
  PYTHONHASHSEED="$seed" "$p" -B -Werror "$here/r2d_cf_irq_017.py" \
    --repo "$base" --toolchain-root "$old" --comparison-root "$new" >"$out/$seed.json"
  cmp "$out/$seed.json" "$here/R2D-CF-IRQ-017.json"
  printf 'seed=%d R2D_vm_runs=36 empty_machine_queries=2 receipt_sha256=%s\n' "$seed" \
    "$(sha256sum "$out/$seed.json" | cut -d ' ' -f 1)"
done
cmp "$out/421.json" "$out/863.json"
(cd "$here" && "$p" -B -Werror -m unittest -v test_r2d_cf_irq_017)
