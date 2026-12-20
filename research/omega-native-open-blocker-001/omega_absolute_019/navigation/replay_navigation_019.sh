#!/usr/bin/env bash
# Author own fictional profiles in memory; print receipts and no media.
set -euo pipefail
if ! [[ $# == 3 || $# == 4 ]]; then
  echo "usage: $0 EXACT_018 EXACT_017 EXACT_016 [PRIVATE_EXACT_FONT]" >&2
  exit 2
fi
for x in "$@"; do [[ "$x" == /* ]] || { echo 'absolute exact paths required' >&2; exit 2; }; done
cd -- "$(dirname -- "$0")"
export OMEGA019_BASE18="$1" OMEGA019_BASE17="$2" OMEGA019_BASE16="$3"
py="${PYTHON:-python3}"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
for seed in 431 863; do
  export PYTHONHASHSEED="$seed"
  "$py" -B -Werror navigation_replay_019.py --base18 "$1" --base17 "$2" --base16 "$3" > "$tmp/$seed.json"
  cmp -- "$tmp/$seed.json" ROUTE-LAB-019.json
  "$py" -B -Werror -m unittest -v test_navigation_019 >"$tmp/$seed.txt" 2>&1 || { cat "$tmp/$seed.txt" >&2; exit 1; }
  sed -E 's/^Ran ([0-9]+) tests in [0-9.]+s$/Ran \1 tests (elapsed time omitted)/' "$tmp/$seed.txt" | cmp - NAV-UNIT-019.txt
  if [[ $# == 4 ]]; then
      "$py" -B -Werror navigation_replay_019.py --base18 "$1" --base17 "$2" --base16 "$3" \
        --case main --case terrace3 --font "$4" > "$tmp/font-$seed.json"
      cmp -- "$tmp/font-$seed.json" ROUTE-FONT-019.json
  fi
done
sha256sum -c SHA256-NAV-019.txt
printf 'Two exact held route/FEA replay receipts and both unit runs agree. NO_GO.\n'
