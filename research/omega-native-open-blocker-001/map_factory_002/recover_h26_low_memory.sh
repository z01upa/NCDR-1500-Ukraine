#!/usr/bin/env bash
# Reproduce the historical disabled H26 reference using exact public OSM inputs.
# No firmware or optical image is produced. The canonical H23 archive is a private intermediate.
set -euo pipefail
umask 077
unset PYTHONOPTIMIZE
if (( $# != 5 )); then
  echo "usage: $0 REPO GEOFABRIK_261215_PBF KHARKIV_RELATION_FULL_OSM EXACT_H6_DUAL_ZIP NEW_WORK_DIR" >&2
  exit 2
fi
BASE=$(realpath -e -- "$1")
NATIONAL=$(realpath -e -- "$2")
KNOW_BOUNDARY=$(realpath -e -- "$3")
H6=$(realpath -e -- "$4")
WORK=$(realpath -m -- "$5")
R="$BASE/research/omega-native-open-blocker-001"
ARM="$BASE/research/omega-armageddon"
CITY="$BASE/research/omega-kharkiv-complete/source"
PY=$(command -v -- "${PYTHON:-python3.12}")
export M2_RECOVERY_PY="$PY"
P="$WORK/source"
D="$WORK/reference"
test "$(git -C "$BASE" rev-parse HEAD)" = "1c937dffe827431830d9e3f531a2b9272e958f8d"
git -C "$BASE" diff --exit-code HEAD -- "$R" "$ARM" "$CITY"
printf '%s  %s\n' 82c23adb881ae522359af9fc11a2b95077ab089dd1d156ee38bb9bf0833e8dad "$NATIONAL" | sha256sum -c -
printf '%s  %s\n' b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c "$H6" | sha256sum -c -
"$PY" -I -B - <<'PY_ENV'
# Process environment must match the original detached writer toolchain.
import sys,zlib
assert sys.version_info[:3] == (3,12,16), sys.version
assert zlib.ZLIB_RUNTIME_VERSION == '1.4', zlib.ZLIB_RUNTIME_VERSION
PY_ENV
"$PY" -B - <<'PY_DIST'
from importlib.metadata import version
assert (version('osmium'), version('shapely')) == ('4.4.0', '2.2.0')
PY_DIST
export PYTHONPATH="$R/h21_process:$R/h22_process:$R/h23_process:$R/h25_process:$R/h5_factory:$ARM/factory${PYTHONPATH:+:$PYTHONPATH}"
mkdir -- "$WORK"
mkdir -- "$P" "$WORK/runtime-bin"
printf '%s\n' '#!/bin/sh' 'exec "$M2_RECOVERY_PY" "$@"' > "$WORK/runtime-bin/python"
chmod 700 "$WORK/runtime-bin/python"
cp -- "$KNOW_BOUNDARY" "$P/boundary.osm"
if [[ -n ${M2_FROZEN_CITY:-} ]]; then
  cp -- "$M2_FROZEN_CITY" "$P/envelope.CIVIL_ONLY.osm"
fi
cp -- "$ARM/territory/PISOCHYN-OSM-3559942-v35.geojson" "$P/"
printf '%s  %s\n' 3b30b87c9a9cf9907bd459d6ca1033a5e4f64c8065cfcdec8ddbec533d09023e "$P/PISOCHYN-OSM-3559942-v35.geojson" | sha256sum -c -
(
cd -- "$P"
"$PY" -B "$CITY/boundary_polygon.py" > boundary-extracted-current.geojson
"$PY" -B - <<'PY_BOUNDARY'
import hashlib,json
from pathlib import Path
observed=json.loads(Path('boundary-extracted-current.geojson').read_bytes())
p=observed['features'][0]['properties']
assert (p.get('relation'),p.get('version'))==(3154746,'82')
observed_sha=p['source_sha256']
historical_sha='61f69da58f4d6be3f6b64cd7ad6395f2b07caa23da729b2066b84f408327efb5'
# The exact ring is authenticated by the frozen GeoJSON SHA below.
# Retain historical provenance only for the historical GeoJSON; never relabel the live /full input.
p['source_sha256']=historical_sha
expected='10125bd52bf074965229170f1cd999a1987aa02410cd3855bc1a43bf9887e2b8'
result=(json.dumps(observed)+'\n').encode()
assert hashlib.sha256(result).hexdigest()==expected, 'Kharkiv polygon pin mismatch'
with open('boundary.geojson','xb') as f: f.write(result)
with open('BOUNDARY-RECOVERY.json','x') as f:
 json.dump(dict(observed_full_sha256=observed_sha, historical_full_sha256=historical_sha,
                observed_full_matches_historical=observed_sha==historical_sha,
                exact_geojson_sha256=expected, relation=3154746, version=82),f,indent=2,sort_keys=True)
 f.write('\n')
PY_BOUNDARY
"$PY" -B - "$CITY/extract_city_v2.py" "$ARM/territory/union_source.py" <<'PY_PREPARE'
from pathlib import Path
import ast,sys
def replace_once(text,before,after):
 assert text.count(before)==1, 'pinned recovery helper shape mismatch'
 return text.replace(before,after)
def write(name,text):
 ast.parse(text)
 with open(name,'x') as f: f.write(text)
city=Path(sys.argv[1]).read_text()
for before,after in (
 ('check=prep(poly)\n','check=prep(poly)\nlo,bot,hi,top=poly.bounds\n'),
 (' def node(self,n):\n  if not allowed',
  ' def node(self,n):\n  if not (lo<=n.location.lon<=hi and bot<=n.location.lat<=top):return\n  if not allowed'),
 ('  if len(set(points))<2:return\n',
  '  if len(set(points))<2:return\n  x,y=zip(*points)\n  if max(x)<lo or min(x)>hi or max(y)<bot or min(y)>top:return\n'),
):
 city=replace_once(city,before,after)
write('city_exact_bbox_prefilter.py',city)
union=Path(sys.argv[2]).read_text()
union=replace_once(union,"            Select().apply_file(str(national),locations=True,idx='flex_mem')",
    "            Select().apply_file(str(national),locations=True,\n"
    "                idx='sparse_file_array,'+__import__('os').environ['M2_LOCATION_INDEX'],\n"
    "                filters=[osmium.filter.EmptyTagFilter()])")
write('union_exact_tag_filter.py',union)
PY_PREPARE
# Derived scripts change only a safely negative bounding check or where the
# exact source index is stored. Both final XML digests and the union receipt
# must still match those published before this campaign.
export TMPDIR="$WORK" M2_LOCATION_INDEX="$WORK/pisochyn.locations.idx"
if [[ -z ${M2_FROZEN_CITY:-} ]]; then
  "$PY" -B city_exact_bbox_prefilter.py "$NATIONAL" envelope.CIVIL_ONLY.osm > CITY-EXTRACT.json
fi
echo 'b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52  envelope.CIVIL_ONLY.osm' | sha256sum -c -
PYTHONPATH="$ARM/territory:$PYTHONPATH" "$PY" -B union_exact_tag_filter.py "$NATIONAL" envelope.CIVIL_ONLY.osm PISOCHYN-OSM-3559942-v35.geojson DUAL-SOURCE.osm > UNION.json
cmp UNION.json "$R/h22_process/UNION.json"
)
hash_check() {
  printf '%s  %s\n' "$1" "$2" | sha256sum -c -
}
hash_check 'a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741' "$P/DUAL-SOURCE.osm"
hash_check 'b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c' "$H6"
mkdir -- "$D"
ln "$P/DUAL-SOURCE.osm" "$D/DUAL-SOURCE.osm"
unzip -p "$H6" KHARKIV-PISOCHYN-NON-DRIVABLE.mp0lab > "$D/DUAL-H6.mp0lab"
hash_check '87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0' "$D/DUAL-H6.mp0lab"
echo H22_GEOMETRY_REBUILD
"$PY" -B "$ARM/factory/build.py" "$D/DUAL-SOURCE.osm" "$D/build" --lab-long-s4 --lab-coincident-keys > "$D/BUILD-MP0.json"
cmp "$D/build/Region.NON_DRIVABLE_FIXTURE.mp0lab" "$D/DUAL-H6.mp0lab"
hash_check 'f523df2362512bb40686adfcf7ed6eff2b259c3fb34180baa931a5cbdfd946dc' "$D/build/LAB_REVISION.json"
echo H22_CANONICAL_CROSSWALK_REBUILD
"$PY" -B "$ARM/mp0_crosswalk/mp0_crosswalk.py" "$D/DUAL-SOURCE.osm" "$D/DUAL-H6.mp0lab" "$D/build/LAB_REVISION.json" --local-ledger "$D/DUAL-CROSSWALK.private.json" > "$D/DUAL-CROSSWALK.json"
LEDGER='b5c33848cc1284677ed8aa92a865cf809724907443210173f219526c00eb822f'
hash_check "$LEDGER" "$D/DUAL-CROSSWALK.private.json"
cmp "$D/DUAL-CROSSWALK.json" "$R/h22_process/DUAL-CROSSWALK.json"
READER="$ARM/factory/tools/NCDR224_INDEPENDENT_VERIFIER.py"
hash_check '773f658ae1a67368eee1cd91fae72dbc94fc57496b9d5e9623b0e13bfdbce90c' "$READER"
echo H22_LOGICAL_STREET_RESOURCES_REBUILD
"$PY" -B "$R/h22_process/dual_search.py" "$D/DUAL-SOURCE.osm" "$H6" "$D/DUAL-CROSSWALK.private.json" "$P/boundary.geojson" "$P/PISOCHYN-OSM-3559942-v35.geojson" "$READER" "$D/H22-LOGICAL" --ledger-sha256 "$LEDGER" --local-bindings > "$D/H22-LOGICAL-PROOF.json"
cmp "$D/H22-LOGICAL/DUAL-SEARCH-EVIDENCE.json" "$R/h22_process/DUAL-SEARCH-EVIDENCE.json"
RD="$D/H22-LOGICAL/DUAL.NON_DRIVABLE.rdlogical"
hash_check '21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108' "$RD"
echo H23_BINDING_AND_TYPED_LEDGER_REBUILD
"$PY" -B "$R/h23_process/build_binding.py" "$D/DUAL-SOURCE.osm" "$D/DUAL-CROSSWALK.private.json" "$D/build/LAB_REVISION.json" "$D/DUAL-OCCURRENCES.private.json" > "$D/H23-BINDING-PROOF.txt"
"$PY" -B "$R/h23_process/typed_reissue.py" "$D/DUAL-H6.mp0lab" "$READER" "$D/DUAL-OCCURRENCES.private.json" "$RD" "$D/H22-LOGICAL/PRIVATE-RD-BINDINGS.json" --private-output "$D/H23-RD-TYPED.private.json" > "$D/H23-TYPED-PROOF.json"
echo H23_CANONICAL_RESOURCE_PACKAGE_REBUILD
"$PY" -B "$R/h23_process/dual_pack.py" "$H6" "$D/H22-LOGICAL" "$D/H23-DISABLED" --zip > "$D/H23-PACK-PROOF.json"
Z="$D/H23-DISABLED/H23-DUAL-EIGHT.NON_DRIVABLE.zip"
hash_check 'b2a0f790a584129b45924071142719696759f57d522876998e97d28d616ddecc' "$Z"
cmp "$D/H23-DISABLED/H23-MANIFEST.json" "$R/h23_process/CANONICAL-MANIFEST.json"
echo H26_IMMUTABLE_LAB_REBUILD
PATH="$WORK/runtime-bin:$PATH" bash "$R/h26_process/rebuild_h26.sh" "$D" "$D/H22-LOGICAL" "$Z" "$D/H26"
hash_check '824ec2a50abba48c3657e8c894bba4d16c3dcb765140dad8b2298c7e0130b642' "$D/H26/H26.NON_DRIVABLE.MP0.lab"
hash_check '1f7a77b642a6ecdd6fd221ae6cdb0674a66442c1d094ee2978274cb86c04b9e7' "$D/H26/FINAL-CROSSWALK.private.json"
cmp "$D/H26/TRANSACTION.json" "$R/h26_process/TRANSACTION.json"
rm -f -- "$WORK/pisochyn.locations.idx"
echo H26_EXACT_TRIPLE_AND_MANIFEST_CONFIRMED
