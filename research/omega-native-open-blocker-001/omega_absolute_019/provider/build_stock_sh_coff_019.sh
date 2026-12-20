#!/usr/bin/env bash
# Build stock GNU's open SH-COFF assembler and object reader; no SDK products.
set -euo pipefail
(($#==2)) || { printf '%s\n' "usage: $0 PINNED_GNU_SOURCE NEW_PRIVATE_BUILD_DIR" >&2; exit 2; }
src=$(realpath -- "$1")
rev=815d9a14cbbb3b81843f7566222c87fb22e7255d
test "$(git --no-replace-objects -C "$src" rev-parse HEAD)" = "$rev"
test -z "$(git --no-replace-objects -C "$src" status --porcelain --untracked-files=no)"
mkdir -- "$2"
cd -- "$2"
jobs=$(getconf _NPROCESSORS_ONLN)
if ((jobs>3)); then jobs=3; fi
CFLAGS='-O2 -Wno-error' "$src/configure" --target=sh-unknown-pe \
    --disable-nls --disable-gdb --disable-gdbserver --disable-sim --disable-gprof \
    --disable-gprofng --disable-werror --without-zstd --disable-shared >configure.log 2>&1
make -j "$jobs" MAKEINFO=true all-gas all-libctf configure-binutils >build.log 2>&1
# Building the exact object reader does not need the whole yacc-dependent suite.
make -C binutils -j "$jobs" MAKEINFO=true objdump >>build.log 2>&1
gas/as-new --version | head -n 2
binutils/objdump --version | head -n 1
