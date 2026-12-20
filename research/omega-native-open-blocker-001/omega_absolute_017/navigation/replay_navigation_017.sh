#!/usr/bin/env bash
# Exact, separate original numeric and fictional graph controls; no disc writes.
set -euo pipefail
if (($# != 3)); then
    printf 'usage: %s REPO016 PRIVATE_STOCK_SECTIONS OWNED_BENELUX_ISO\n' "$0" >&2
    exit 2
fi
p=${PYTHON:-python3}
here=$(cd -- "$(dirname -- "$0")" && pwd)
repo=$(realpath -- "$1")
modules=$(realpath -- "$2")
disc=$(realpath -- "$3")
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
for seed in 173 829; do
    export PYTHONHASHSEED=$seed
    "$p" -B -Werror "$here/native_route_endpoint_017.py" --repo "$repo" \
        --modules "$modules" --original "$disc" > "$tmp/native-$seed.json"
    cmp "$tmp/native-$seed.json" "$here/NAV-ENDPOINT-FRONTIER-017.json"
    "$p" -B -Werror "$here/native_endpoint_mirror_017.py" --repo "$repo" \
        --modules "$modules" --original "$disc" > "$tmp/mirror-$seed.json"
    cmp "$tmp/mirror-$seed.json" "$here/NAV-ENDPOINT-MIRROR-017.json"
    "$p" -B -Werror "$here/../road/author_road_017.py" --repo "$repo" \
        --output "$tmp/map-$seed.NON_DRIVABLE" > "$tmp/road-$seed.json"
    "$p" -B -Werror "$here/fictional_address_route_017.py" --repo "$repo" \
        --transaction "$tmp/map-$seed.NON_DRIVABLE" > "$tmp/address-$seed.json"
    cmp "$tmp/address-$seed.json" "$here/FICTIONAL-ADDRESS-ROUTE-017.json"
done
diff -qr "$tmp/map-173.NON_DRIVABLE" "$tmp/map-829.NON_DRIVABLE"
cmp "$tmp/road-173.json" "$tmp/road-829.json"
set +e
"$p" -B -Werror "$here/native_route_endpoint_017.py" --repo "$repo" --modules "$modules" \
    --original "$tmp/map-173.NON_DRIVABLE/A/binding.json" > "$tmp/negative.out" 2> "$tmp/negative.err"
rc=$?
set -e
test "$rc" -eq 2
test ! -s "$tmp/negative.out"
grep -qiE 'sha|pin|original|reference' "$tmp/negative.err"
(cd "$here"; "$p" -B -Werror -m unittest discover -v; sha256sum -c SHA256-NAV-017.txt)
printf '%s\n' 'Two exact route studies reproduced. No native provider or acceptance.'
