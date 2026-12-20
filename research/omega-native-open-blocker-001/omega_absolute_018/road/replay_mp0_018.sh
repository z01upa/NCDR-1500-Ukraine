#!/usr/bin/env bash
# Independent clean, held-only replays. Usage: this BASE17 BASE16 FRESH.NON_DRIVABLE [MODULES] [H26_MP0]
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
B17=$(realpath "$1"); B16=$(realpath "$2")
OUT=$(realpath -m "$3"); M=${4:-}; H26=${5:-}
PYTHON=${PYTHON:-python3.12}
[[ "$OUT" = *.NON_DRIVABLE && ! -e "$OUT" && ! -L "$OUT" && -d "$(dirname "$OUT")" ]]
[[ -z "$M" ]] || M=$(realpath "$M")
[[ -z "$H26" ]] || H26=$(realpath "$H26")
cd "$HERE"
export OMEGA018_BASE="$B17" OMEGA018_BASE16="$B16"
XML_PIN=$(sha256sum FICTIONAL-BRIDGES-018.osm | cut -d' ' -f1)
OSM=research/omega-native-open-blocker-001/map_factory_002/Kharkiv-Kosmichna-MF002.osm
OSM_PIN=449d190e21106bb4521faeee3c21f88fb68e0dd0edbe88738e405d54c8d2b656
mkdir -m 700 "$OUT"
for seed in 251 683; do
  export PYTHONHASHSEED="$seed"
  dir="$OUT/$seed"
  mkdir -m 700 "$dir"
  profiles=()
  for layout in A B; do
    p="$dir/road-${layout}.NON_DRIVABLE"
    profiles+=("$p")
    "$PYTHON" -B mp0_container_018.py --base17 "$B17" build --base16 "$B16" --layout "$layout" --output "$p" \
      > "$dir/MP0-017-${layout}-018.json"
    "$PYTHON" -B mp0_container_018.py --base17 "$B17" verify --profile "$p" | cmp - "$dir/MP0-017-${layout}-018.json"
    p="$dir/bridge-${layout}.NON_DRIVABLE"
    profiles+=("$p")
    "$PYTHON" -B osm_bridge_018.py --source FICTIONAL-BRIDGES-018.osm --expected-sha256 "$XML_PIN" \
      --config FICTIONAL-BRIDGES-018.json --base17 "$B17" --base16 "$B16" --layout "$layout" --output "$p" \
      > "$dir/OSM-BRIDGE-${layout}-018.json"
  done
  opt=()
  [[ -z "$H26" ]] || opt=(--strict-h26 "$H26")
  "$PYTHON" -B mp0_controls_018.py --base17 "$B17" "${opt[@]}" "${profiles[@]}" > "$dir/MP0-CATALOG-CONTROLS-018.json"
  if [[ -n "$M" ]]; then
    "$PYTHON" -B mp0_native_s8_018.py --base17 "$B17" --base16 "$B16" --modules "$M" "${profiles[@]}" \
      > "$dir/MP0-NATIVE-S8-018.json"
  fi
  "$PYTHON" -B osm_bridge_018.py --source "$B17/$OSM" --expected-sha256 "$OSM_PIN" > "$dir/OSM-KOSMICHNA-IMPORT-018.json"
  "$PYTHON" -B -Werror -m unittest -v test_mp0_018 > "$OUT/$seed.raw-tests.log" 2>&1
  sed -E 's/^Ran ([0-9]+) tests? in .+$/Ran \1 tests/' "$OUT/$seed.raw-tests.log" > "$dir/MP0-UNIT-018.txt"
done
diff -qr "$OUT/251" "$OUT/683"
"$PYTHON" -B - "$OUT" <<'PY'
from pathlib import Path
import sys
import zlib
from mp0_container_018 import canonical,digest,HOLD
out=Path(sys.argv[1])
def inventory(d):
    return {p.relative_to(d).as_posix():dict(bytes=p.stat().st_size,sha256=digest(p.read_bytes()))
            for p in sorted(d.rglob("*")) if p.is_file()}
a,b=(inventory(out/seed) for seed in ("251","683"))
if a!=b:
    raise SystemExit("independent clean replay produced a byte discrepancy")
receipt=dict(schema="omega018-mp0-independent-replay-v1",release=HOLD,clean_seeds=[251,683],
             equal=True,identical_files=len(a),identical_bytes=sum(x["bytes"] for x in a.values()),
             zlib_runtime=zlib.ZLIB_RUNTIME_VERSION,files=a)
(out/"MP0-DOUBLE-REPLAY-018.json").write_bytes(canonical(receipt))
PY
