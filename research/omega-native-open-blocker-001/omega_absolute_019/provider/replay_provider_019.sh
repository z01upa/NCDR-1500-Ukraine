#!/usr/bin/env bash
# Replays authored tests; neither toolchain branch launches a target candidate.
set -euo pipefail
export LC_ALL=C
(($#==3)) || { printf '%s\n' "usage: $0 REPO018 STOCK_SH_COFF_BUILD NEW_PRIVATE_RESULTS" >&2; exit 2; }
base=$(realpath -- "$1")
tools=$(realpath -- "$2")
test "$(git --no-replace-objects -C "$base" rev-parse HEAD)" = d5d0c757b608987c272a46f439a170fe76117e85
here=$(cd "$(dirname -- "$0")" && pwd -P)
mkdir -- "$3"
out=$(realpath -- "$3")
export OMEGA019_P18="$base/research/omega-native-open-blocker-001/omega_absolute_018/provider"
(cd "$OMEGA019_P18"; sha256sum -c SHA256-PROVIDER-018.txt >/dev/null)
for opt in 0 2; do
 (cd "$here"; OMEGA019_OPT=$opt python3 -B -Werror -m unittest -v test_provider_019)
done >"$out/tests.raw" 2>&1
sed -E 's/^Ran ([0-9]+) tests in .*s$/Ran \1 tests/' "$out/tests.raw" >"$out/tests.log"
"$tools/gas/as-new" --version | head -n 1 >"$out/tool-versions.txt"
"$tools/binutils/objdump" --version | head -n 1 >>"$out/tool-versions.txt"
for n in a b; do
 mkdir -- "$out/$n"
 (cd "$out/$n"; "$tools/gas/as-new" --little --isa=sh4-nofpu -o leaf.o "$here/pe_toolchain_leaf_019.S"
  "$tools/binutils/objdump" -f -h -d leaf.o >readback.txt
  grep -q 'file format pe-shl' readback.txt
  grep -q 'mov.*#17,r0' readback.txt
  python3 -B "$here/provider_coff_019.py" leaf.o >coff.json)
done
cmp "$out/a/leaf.o" "$out/b/leaf.o"
cmp "$out/a/readback.txt" "$out/b/readback.txt"
cmp "$out/a/coff.json" "$out/b/coff.json"
# Deliberately use the available native compiler in this negative preflight:
# it must not impersonate Microsoft's SH4 Windows CE SDK.
rc=0
(
 cd "$here"
 cc "-I$OMEGA019_P18" -c provider_probe_wince_019.c -o "$out/unqualified.o"
) >"$out/ce-sdk.stdout" 2>"$out/ce-sdk.stderr" || rc=$?
test "$rc" != 0 && test ! -e "$out/unqualified.o"
grep -q 'needs the matching Windows CE SDK and compiler' "$out/ce-sdk.stderr"
grep -q 'windows.h: No such file or directory' "$out/ce-sdk.stderr"
printf '%s\n' "No CE SDK build or execution; ordinary recorder tests and stock SH COFF control passed."
