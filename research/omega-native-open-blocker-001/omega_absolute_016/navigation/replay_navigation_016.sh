#!/bin/sh
set -eu
if [ "$#" -lt 4 ] || [ "$#" -gt 5 ]; then
  echo "usage: $0 PYTHON EXACT_REPO_015 OWNED_MODULES OWNED_BNL [NEGATIVE_ARCHIVE]" >&2
  exit 2
fi
PYTHON=$1
REPO=$2
MODULES=$3
ORIGINAL=$4
WRONG=${5-}
cd "$(dirname -- "$0")"
TMP_PRIVATE=$(mktemp -d)
trap 'rm -rf -- "$TMP_PRIVATE"' EXIT HUP INT TERM
"$PYTHON" -B -Werror -m unittest -v test_navigation_016
for SEED in 239 619; do
  PYTHONHASHSEED=$SEED "$PYTHON" -B -Werror native_goal_order_016.py \
    --repo "$REPO" --modules "$MODULES" --original "$ORIGINAL" > "$TMP_PRIVATE/nav-$SEED.json"
  cmp "$TMP_PRIVATE/nav-$SEED.json" NAV-GOAL-ENCOUNTER-016.json
  PYTHONHASHSEED=$SEED "$PYTHON" -B -Werror ../road/author_road_016.py \
    --repo "$REPO" --output "$TMP_PRIVATE/road-$SEED.NON_DRIVABLE" > "$TMP_PRIVATE/road-$SEED.json"
  PYTHONHASHSEED=$SEED "$PYTHON" -B -Werror fictional_route_control_016.py \
    --transaction "$TMP_PRIVATE/road-$SEED.NON_DRIVABLE" > "$TMP_PRIVATE/control-$SEED.json"
  cmp "$TMP_PRIVATE/control-$SEED.json" FICTIONAL-ROUTE-CONTROL-016.json
done
if [ -n "$WRONG" ]; then
  STATUS=0
  "$PYTHON" -B -Werror native_goal_order_016.py \
    --repo "$REPO" --modules "$MODULES" --original "$WRONG" \
    > "$TMP_PRIVATE/wrong.stdout" 2> "$TMP_PRIVATE/wrong.stderr" || STATUS=$?
  test "$STATUS" -eq 2
  test ! -s "$TMP_PRIVATE/wrong.stdout"
  grep -Fq 'OMEGA 016 NAV HOLD: wrong original media' "$TMP_PRIVATE/wrong.stderr"
fi
sha256sum -c SHA256-NAV-016.txt
