#!/usr/bin/env bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd -P)
dir="$repo/evidence/omega-metropolis"
source_osm=$(realpath "$1")
output=$(mkdir -p "$2" && cd "$2" && pwd -P)
export PYTHON=${PYTHON:-python3.12}
cd "$repo"
sha=b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52
printf '%s  %s\n' "$sha" "$source_osm" | sha256sum -c
args=(--source "$source_osm" --source-sha256 "$sha" --bbox 36.1055541 49.8784822 36.4554864 50.1047533)
for curve in A B; do
  ./factory.sh lab-region build "$output/$curve.GEOMETRY_ONLY" "${args[@]}" --budget 8000 > "$output/$curve.json"
done
cmp "$output/A.json" "$output/B.json"
file=Region.NON_DRIVABLE_FIXTURE.mp0lab
cmp "$output/A.GEOMETRY_ONLY/$file" "$output/B.GEOMETRY_ONLY/$file"
expected=7d2a8878ac115c152e6ff705b96bc4ff3b19e26e4a7188d4a88d5f07c1a53c7d
printf '%s  %s\n' "$expected" "$output/A.GEOMETRY_ONLY/$file" | sha256sum -c
rc=0
./factory.sh lab-breakthrough build "$output/Blocked.MAP_LAB_ONLY" "${args[@]}" --city Харків --profile uk --address-preflight > "$output/address.stdout" 2> "$output/address.json" || rc=$?
test "$rc" -eq 2
test ! -e "$output/Blocked.MAP_LAB_ONLY"
"$PYTHON" -B - "$dir/address/AFTER_NUMERO.json" "$output/address.json" <<'PY'
import json,sys
a,b=(json.load(open(p,encoding='utf-8')) for p in sys.argv[1:])
if a!=b or b['status']!='BLOCKED':
    raise SystemExit('address findings changed or safety gate did not block')
PY
rc=0
./factory.sh release-preflight || rc=$?
test "$rc" -eq 2
printf '%s\n' 'GEOMETRY_ONLY verified. Address BLOCKED. Product NO_GO.'
