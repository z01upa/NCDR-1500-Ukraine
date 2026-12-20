#!/usr/bin/env bash
# Exact previous sources; private temporary NON_DRIVABLE profiles only.
set -euo pipefail
if ! [[ $# == 2 || $# == 4 ]]; then
  echo "usage: $0 EXACT_OMEGA_017 EXACT_OMEGA_016 [PRIVATE_SECTIONS PRIVATE_ORIGINAL_BNL]" >&2
  exit 2
fi
cd -- "$(dirname -- "$0")"
base17=$1
base16=$2
py="${PYTHON:-python3}"
ls -d -- "$base17" "$base16" >/dev/null
t=$(mktemp -d)
trap 'rm -rf -- "$t"' EXIT
osm=../road/FICTIONAL-BRIDGES-018.osm
cfg=../road/FICTIONAL-BRIDGES-018.json
osm_sha=$(sha256sum -- "$osm")
osm_sha=${osm_sha%% *}
printf 'non-map negative source\n' > "$t/wrong.dat"
for seed in 381 817; do
  export PYTHONHASHSEED="$seed"
  work="$t/$seed"
  mkdir -- "$work"
  for letter in A B; do
    "$py" -B -Werror ../road/mp0_container_018.py --base17 "$base17" build \
       --base16 "$base16" --layout "$letter" --output "$work/shared$letter.NON_DRIVABLE" > "$work/shared$letter.report"
    "$py" -B -Werror ../road/osm_bridge_018.py --source "$osm" --expected-sha256 "$osm_sha" \
       --config "$cfg" --base17 "$base17" --base16 "$base16" --layout "$letter" \
       --output "$work/bridge$letter.NON_DRIVABLE" > "$work/bridge$letter.report"
  done
  for control in shared bridge; do
    "$py" -B -Werror fictional_route_018.py --repo "$base17" --control "$control" \
       --a "$work/${control}A.NON_DRIVABLE" --b "$work/${control}B.NON_DRIVABLE" > "$work/$control.json"
    cmp -- "$work/$control.json" "ROUTE-${control^^}-018.json"
  done
  rc=0
  "$py" -B -Werror fictional_route_018.py --repo "$base17" \
    --a "$work/sharedA.NON_DRIVABLE" --b "$work/bridgeB.NON_DRIVABLE" > "$work/mixed.out" 2> "$work/mixed.err" || rc=$?
  [[ "$rc" == 2 && ! -s "$work/mixed.out" ]]
  grep -q 'distinct physical editions of one exact source' "$work/mixed.err"
  "$py" -B -Werror route_result_contract_018.py --repo "$base17" > "$work/audit.json"
  cmp -- "$work/audit.json" ROUTE-CONTRACT-018.json
  if [[ $# == 4 ]]; then
    "$py" -B -Werror native_near_end_018.py --repo "$base17" --modules "$3" --original "$4" > "$work/native.json"
    cmp -- "$work/native.json" NAV-NEAR-END-018.json
    rc=0
    "$py" -B -Werror native_near_end_018.py --repo "$base17" --modules "$3" --original "$t/wrong.dat" \
        > "$work/wrong.out" 2> "$work/wrong.err" || rc=$?
    [[ "$rc" == 2 && ! -s "$work/wrong.out" ]]
    grep -q 'wrong original media' "$work/wrong.err"
  fi
done
diff -qr -- "$t/381" "$t/817"
"$py" -B -Werror -m unittest -v test_navigation_018
sha256sum -c SHA256-NAV-018.txt
printf 'Exact fictional twins, source mix refusal and independent route evidence: OK\n'
