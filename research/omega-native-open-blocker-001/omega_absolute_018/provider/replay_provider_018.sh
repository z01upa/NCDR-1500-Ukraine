#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
if (($# != 6)); then
    printf '%s\n' 'usage: replay_provider_018.sh REPO017 PRIVATE_ISO PRIVATE_ROM_PACKET SH4_GCC SH4_BIN_DIR NEW_OUT' >&2
    exit 2
fi
source_dir=$(cd -- "$(dirname -- "$0")" && pwd -P)
repo=$1 iso=$2 rom=$3 cross=$(realpath -- "$4") shbin=$(realpath -- "$5") out=$6
reference="$repo/research/omega-native-open-blocker-001/omega_absolute_017/provider/PROVIDER-ORDINARY-APIS-017.json"
cc=${CC:-cc}
python=${PYTHON:-python3}
mkdir -- "$out"
out=$(realpath -- "$out")
cd "$source_dir"
"$python" -B -Werror -m unittest -q test_provider_018.py >"$out/unit.raw" 2>&1
sed -E 's/Ran ([0-9]+) tests in [0-9.]+s/Ran \1 tests/' "$out/unit.raw" >"$out/unit.txt"
for opt in 0 2; do
    "$cc" -std=c89 -Wall -Wextra -Werror -pedantic "-O$opt" -fPIC -shared provider_stream_018.c -o "$out/host$opt.so"
    "$python" -B -Werror provider_evidence_018.py --repo "$repo" control --own-host-lib "$out/host$opt.so" \
        --iso "$iso" --rom-packet "$rom" >"$out/stream$opt.json"
done
cmp "$out/stream0.json" "$out/stream2.json"
mkdir -- "$out/driver-tools"
ln -s "$shbin/sh4-linux-gnu-as" "$out/driver-tools/as"
"$cross" -dumpmachine >"$out/compiler.target"
"$cross" --version | sed -n '1p' >"$out/compiler.version"
"$cross" -B"$out/driver-tools/" -std=c89 -ffreestanding -fno-ident -fno-stack-protector -fno-pic -fno-pie \
    -fno-asynchronous-unwind-tables -fno-unwind-tables -m4-nofpu -ml -Wa,--isa=sh4-nofpu \
    -O2 -Wall -Werror -c provider_stream_018.c -o "$out/provider_stream_018.o"
"$shbin/sh4-linux-gnu-readelf" -h "$out/provider_stream_018.o" >"$out/cross-inspector.txt"
rc=0
"$python" -B -Werror provider_binary_018.py "$out/provider_stream_018.o" --exports "$reference" >"$out/cross.json" || rc=$?
[[ "$rc" == 3 ]]
rc=0
"$cross" -B"$out/driver-tools/" -m4-nofpu -ml -c provider_probe_wince_018.c -o "$out/never.o" \
    >"$out/ce-sdk.stdout" 2>"$out/ce-sdk.stderr" || rc=$?
[[ "$rc" != 0 && ! -e "$out/never.o" ]]
grep -q 'needs the matching Windows CE SDK and compiler' "$out/ce-sdk.stderr"
grep -q 'windows.h: No such file or directory' "$out/ce-sdk.stderr"
printf '%s\n' 'SDK compiler: not located' 'Windows CE SDK headers: not located' \
  "Generic cross-compiler CE source compile exit: $rc" 'Generic cross-compiler CE source object emitted: false' \
  'OEM guest launch attempted: false' >"$out/sdk-preflight.txt"
# Independent ordinary desktop PE32 negative, produced by a genuine linker.
# This harmless one-instruction fixture is private, not a target executable.
printf '.text\n.globl start\nstart: ret\n' >"$out/desktop-probe.s"
as --32 -o "$out/desktop-probe.o" "$out/desktop-probe.s"
ld -mi386pe --no-insert-timestamp --subsystem windows -e start \
    -o "$out/desktop-probe.pe" "$out/desktop-probe.o"
objdump -f -p "$out/desktop-probe.pe" | grep -E 'file format|architecture|Subsystem|Magic' >"$out/desktop-inspector.txt"
rc=0
"$python" -B -Werror provider_binary_018.py "$out/desktop-probe.pe" --exports "$reference" >"$out/desktop.json" || rc=$?
[[ "$rc" == 3 ]]
printf '%s\n' 'Provider lane: host original stream and ABI controls completed; OEM/live acceptance remains NO_GO.'
