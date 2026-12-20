#!/usr/bin/env bash
# Run in a build workdir produced by the pinned O20 build-tmu-ab.sh.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
src=qemu-11.1.4
test -x qemu-patched && test -x qemu-stock && test -x tools/bin/ninja
test ! -e qemu-ptea && test ! -e qemu-ptea-arrays
export PATH="$PWD/tools/bin:$PWD/sysroot/usr/bin:$PATH" LD_LIBRARY_PATH="$PWD/sysroot/usr/lib/x86_64-linux-gnu"
export PKG_CONFIG_LIBDIR="$PWD/sysroot/usr/lib/x86_64-linux-gnu/pkgconfig:$PWD/sysroot/usr/share/pkgconfig" PKG_CONFIG_SYSROOT_DIR="$PWD/sysroot"
echo '7997a86f528bfe016c4f6446a2a991e86ac66d5e7d45824109b561c4a18e997a  qemu.tar.xz' | sha256sum -c -
echo 'd69060de8c42da410142414476e4330bbdb46bdef28a621b38249aa30af820d4  qemu-11.1.4/hw/sh4/sh7750.c' | sha256sum -c -
echo '5cd4cd65f494a23059669939602e341d79a16e6dbcac883f780b4d93d7d78260  qemu-11.1.4/target/sh4/helper.c' | sha256sum -c -
cmp ab2/qemu-system-sh4 qemu-patched
patch -d "$src" -p1 <"$here/sh4-ptea-readback.patch"
ninja -C ab2 -j4 qemu-system-sh4 >ptearead-build.log
cp ab2/qemu-system-sh4 qemu-ptea
patch -d "$src" -p1 <"$here/sh4-array2-tc-readback.patch"
ninja -C ab2 -j4 qemu-system-sh4 >arrayread-build.log
cp ab2/qemu-system-sh4 qemu-ptea-arrays
sha256sum qemu-stock qemu-patched qemu-ptea qemu-ptea-arrays >build-pins.sha256
