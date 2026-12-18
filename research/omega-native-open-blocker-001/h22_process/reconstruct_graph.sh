#!/usr/bin/env bash
# Recreate the exact pre-existing H6 lab graph and its source crosswalk.
set -euo pipefail
if [[ $# != 5 ]]; then
    printf '%s\n' "Usage: $0 ARMAGEDDON_ROOT NATIONAL_PBF FROZEN_KH_OSM H6_DUAL_ZIP NEW_DIR" >&2
    exit 2
fi
root=$1; pbf=$2; city=$3; dual=$4; out=$5
# All per-profile graph and source outputs stay local; no ISO.
mkdir -- "$out"
printf '%s  %s\n' b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c "$dual" | sha256sum -c -
python "$root/territory/union_source.py" "$pbf" "$city" \
   "$root/territory/PISOCHYN-OSM-3559942-v35.geojson" "$out/DUAL-SOURCE.osm" > "$out/UNION.json"
printf '%s  %s\n' a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741 "$out/DUAL-SOURCE.osm" | sha256sum -c -
unzip -p "$dual" KHARKIV-PISOCHYN-NON-DRIVABLE.mp0lab > "$out/DUAL-H6.mp0lab"
python "$root/factory/build.py" "$out/DUAL-SOURCE.osm" "$out/build" --lab-long-s4 --lab-coincident-keys
cmp "$out/build/Region.NON_DRIVABLE_FIXTURE.mp0lab" "$out/DUAL-H6.mp0lab"
python "$root/mp0_crosswalk/mp0_crosswalk.py" "$out/DUAL-SOURCE.osm" "$out/DUAL-H6.mp0lab" \
   "$out/build/LAB_REVISION.json" --local-ledger "$out/DUAL-CROSSWALK.private.json" > "$out/DUAL-CROSSWALK.json"
