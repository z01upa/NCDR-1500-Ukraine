#!/usr/bin/env bash
set -euo pipefail
if [[ $# -lt 3 || $# -gt 5 ]]; then
  echo "usage: $0 BASE16 ROAD_TRANSACTION NEW_OUTPUT [MODULES [OWNED_BENELUX]]" >&2
  exit 2
fi
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(realpath "$1")
ROAD=$(realpath "$2")
OUT=$3
PY=${PYTHON:-python3}
extra=()
[[ $# -lt 4 ]] || extra+=(--modules "$(realpath "$4")")
[[ $# -lt 5 ]] || extra+=(--original "$(realpath "$5")")
mkdir "$OUT"
OUT=$(realpath "$OUT")
for seed in 173 619; do
  mkdir "$OUT/$seed"
  for view in A B; do
    PYTHONHASHSEED=$seed "$PY" -B -Werror "$HERE/author_pack_017.py"        --repo "$REPO" --road-layout "$ROAD/$view" "${extra[@]}"        --output "$OUT/$seed/$view.NON_DRIVABLE" > "$OUT/$seed/$view.json"
  done
  "$PY" -B -Werror "$HERE/compare_resource_editions_017.py"       --road-a "$ROAD/A" --road-b "$ROAD/B"       --pack-a "$OUT/$seed/A.NON_DRIVABLE" --pack-b "$OUT/$seed/B.NON_DRIVABLE" > "$OUT/$seed/compare.json"
done
diff -qr "$OUT/173" "$OUT/619"
set +e
"$PY" -B -Werror "$HERE/author_pack_017.py" --repo "$REPO" --road-layout "$ROAD/A"     --output "$OUT/should-not-exist.iso" > "$OUT/rejected.stdout" 2> "$OUT/rejected.stderr"
status=$?
set -e
[[ $status == 2 && ! -s "$OUT/rejected.stdout" && ! -e "$OUT/should-not-exist.iso" ]]
(cd "$HERE"; PYTHONHASHSEED=827 "$PY" -B -Werror -m unittest -v test_resource_pack_017)
echo 'PASS: two clean builds for each physical layout, byte-identical within layout; both cross-edition joins denied; no ISO'
(cd "$OUT/173"; sha256sum A.json B.json compare.json)
