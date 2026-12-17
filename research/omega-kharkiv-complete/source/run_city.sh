#!/usr/bin/env bash
set -euo pipefail
dir=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$dir/../../.." && pwd -P)
src=$(cd "$1" && pwd -P)
out=$(mkdir -p "$2" && cd "$2" && pwd -P)
export PYTHON=${PYTHON:-python3.12}
city="$src/Kharkiv-Full-Civil.osm"
if [ ! -s "$city" ]; then
  (
    cd "$src"
    pbf=ukraine-261215.osm.pbf
    test "$(stat -c %s "$pbf")" -eq 887799242
    sha256sum -c ukraine-261215.sha256
    if [ -s ukraine-261215.provider.md5 ]; then md5sum -c ukraine-261215.provider.md5; fi
    "$PYTHON" -B "$dir/boundary_polygon.py" > "$out/boundary.verify.geojson"
    cmp "$out/boundary.verify.geojson" boundary.geojson
    d=$(mktemp -d "$src/.city-extract.XXXXXX")
    trap 'rm -rf -- "$d"' EXIT
    "$PYTHON" -B "$dir/extract_city_v2.py" "$pbf" "$d/Kharkiv-Full-Civil.osm" > "$d/extract.json"
    "$PYTHON" -B - "$d/extract.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1],encoding='utf-8'))
if r['counts'].get('boundary_in_snapshot')!=1 or not r['road_ways']:
    raise SystemExit('City boundary not confirmed in the source snapshot.')
PY
    cp "$d/extract.json" "$src/Kharkiv-Full-Civil.extract.json"
    mv "$d/Kharkiv-Full-Civil.osm" "$city"
  )
fi
"$PYTHON" -B "$dir/census.py" "$city" > "$out/census.json"
"$PYTHON" -B "$dir/name_audit.py" "$repo" "$city" > "$out/names.json"
read -r sha _ < <(sha256sum "$city")
"$PYTHON" -B - "$src/Kharkiv-Full-Civil.extract.json" "$sha" <<'PY'
import json,sys
r=json.load(open(sys.argv[1],encoding='utf-8'))
if r['sha256']['Kharkiv-Full-Civil.osm']!=sys.argv[2] or r['counts'].get('boundary_in_snapshot')!=1:
    raise SystemExit('Source differs from the city extraction receipt.')
PY
bbox=(36.1055541 49.8784822 36.4554864 50.1047533)
cd "$repo"
run(){
  stage="$1"; shift
  rc=0
  if command -v /usr/bin/time >/dev/null; then
    /usr/bin/time -f '%e seconds, %M KiB peak RSS (host)' -o "$out/$stage.time" "$@" > "$out/$stage.json" 2> "$out/$stage.stderr" || rc=$?
  else
    "$@" > "$out/$stage.json" 2> "$out/$stage.stderr" || rc=$?
  fi
  printf '%s\n' "$rc" > "$out/$stage.exit"
}
run geometry ./factory.sh lab-region build "$out/Kharkiv.GEOMETRY_ONLY" --resume --source "$city" --source-sha256 "$sha" --bbox "${bbox[@]}" --budget 8000
if [ "$(cat "$out/geometry.exit")" = 0 ]; then
  run geometry_verify ./factory.sh lab-region verify "$out/Kharkiv.GEOMETRY_ONLY" --source "$city" --source-sha256 "$sha" --bbox "${bbox[@]}" --budget 8000
  run geometry_repeat ./factory.sh lab-region build "$out/Kharkiv-repeat.GEOMETRY_ONLY" --resume --source "$city" --source-sha256 "$sha" --bbox "${bbox[@]}" --budget 8000
  if [ "$(cat "$out/geometry_repeat.exit")" = 0 ]; then
    cmp "$out/geometry.json" "$out/geometry_repeat.json"
    cmp "$out/Kharkiv.GEOMETRY_ONLY/Region.NON_DRIVABLE_FIXTURE.mp0lab" "$out/Kharkiv-repeat.GEOMETRY_ONLY/Region.NON_DRIVABLE_FIXTURE.mp0lab"
  fi
fi
if [ ! -e "$out/Kharkiv.MAP_LAB_ONLY" ]; then
  run integrated ./factory.sh lab-breakthrough build "$out/Kharkiv.MAP_LAB_ONLY" --source "$city" --source-sha256 "$sha" --bbox "${bbox[@]}" --budget 8000 --city Харків --profile uk --source-transport
fi
if [ -s "$out/integrated.json" ]; then
  mapfile -t pins < <("$PYTHON" -B - "$out/integrated.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1],encoding='utf-8'))
print(r['compile']['scope'])
print(r['compile']['mp0'])
PY
  )
  run integrated_verify ./factory.sh lab-breakthrough verify "$out/Kharkiv.MAP_LAB_ONLY" --source "$city" --source-sha256 "$sha" --bbox "${bbox[@]}" --budget 8000 --city Харків --profile uk --source-transport --expect-scope "${pins[0]}" --expect-mp0 "${pins[1]}"
fi
