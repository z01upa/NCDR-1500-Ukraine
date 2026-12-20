#!/usr/bin/env bash
# Genuine original read-only inputs; no OEM execution, ISO creation or writes.
set -euo pipefail
if (($# != 5)); then
    echo "usage: $0 REPO016 DECODED_ROM RESTORED_MODULES OWNED_BENELUX NEW_LOG_DIR" >&2
    exit 2
fi
p=$(realpath "$(dirname "$0")")
r=$(realpath "$1"); dec=$(realpath "$2"); mod=$(realpath "$3"); bnl=$(realpath "$4")
mkdir "$5"; out=$(realpath "$5")
py=${PYTHON:-python3}; cc=${CC:-cc}
test "$(git -C "$r" rev-parse HEAD)" = ee85fdb6b2f02438f717166de725df54c5fe9ee6
export PYTHONDONTWRITEBYTECODE=1
for spec in 197:0 821:2; do
    s=${spec%:*}; opt=${spec#*:}
    PYTHONHASHSEED=$s "$py" -B -Werror "$p/provider_sources_017.py" \
        --repo-016 "$r" --decoded "$dec" --benelux "$bnl" > "$out/source-$s.json"
    PYTHONHASHSEED=$s "$py" -B -Werror "$p/provider_public_apis_017.py" \
        --repo-016 "$r" --decoded "$dec" --modules "$mod" > "$out/exports-$s.json"
    "$cc" "-O$opt" -std=c89 -pedantic -Wall -Wextra -Werror \
        "$p/provider_abi_017.c" -o "$out/abi-$s"
    "$out/abi-$s" > "$out/abi-$s.json"
    cmp "$out/source-$s.json" "$p/PROVIDER-SOURCE-PLAN-017.json"
    cmp "$out/exports-$s.json" "$p/PROVIDER-ORDINARY-APIS-017.json"
    cmp "$out/abi-$s.json" "$p/PROVIDER-ABI-017.json"
    (cd "$p"; PYTHONHASHSEED=$s "$py" -B -Werror -m unittest -v test_provider_capture_017) \
      > "$out/tests-$s.log" 2>&1
    grep -Eq '^Ran 22 tests in ' "$out/tests-$s.log"
    grep -qx OK "$out/tests-$s.log"
done
# Read-only causal negative: do not try to parse a ROM as an optical original.
set +e
"$py" -B -Werror "$p/provider_sources_017.py" --repo-016 "$r" --decoded "$dec" \
    --benelux "$dec/addressed_image.bin" > "$out/wrong-media.json" 2> "$out/wrong-media.log"
rc=$?
set -e
test "$rc" = 2 && test ! -s "$out/wrong-media.json"
grep -Fq 'not the exact original media size' "$out/wrong-media.log"
printf '%s\n' '197/821: 23 exact media files across two namespaces and an independent reader; ROM/exports/ABI identical; 22 tests in each seed; wrong-metadata-input blocked; no OEM operation.'
