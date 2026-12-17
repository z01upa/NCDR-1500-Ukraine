set -euo pipefail
cd "$(dirname "$0")"
: "${ISO:?}" "${ISO_SHA:?}" "${CHECKOUT:?}" "${CANDIDATE:?}" "${MANIFEST:?}" "${VALIDATOR_ROOT:?}"
export PYTHONPATH="$VALIDATOR_ROOT"
python3.12 compare.py "$ISO" "$ISO_SHA" "$CHECKOUT" "$CANDIDATE" "$MANIFEST" | cmp MATRIX.json -
tmp=$(mktemp -d -p .)
trap 'rm -rf -- "$tmp"' EXIT
expect_block(){
  rc=0
  python3.12 compare.py "$@" >"$tmp/out" 2>"$tmp/err" || rc=$?
  test "$rc" -eq 2
  test ! -s "$tmp/out"
}
expect_block "$ISO" "${ISO_SHA%?}z" "$CHECKOUT" "$CANDIDATE" "$MANIFEST"
cp -a "$CANDIDATE" "$tmp/wrong"
printf X >> "$tmp/wrong/CTY.lab"
expect_block "$ISO" "$ISO_SHA" "$CHECKOUT" "$tmp/wrong" "$MANIFEST"
sed '1d' "$MANIFEST" > "$tmp/incomplete.tsv"
expect_block "$ISO" "$ISO_SHA" "$CHECKOUT" "$CANDIDATE" "$tmp/incomplete.tsv"
echo 'PASS repeat comparison and 3 negative cases'
