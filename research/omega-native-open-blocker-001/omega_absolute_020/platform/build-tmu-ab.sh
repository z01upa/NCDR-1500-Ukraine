#!/usr/bin/env bash
# Run from a fresh build directory. Requires Linux amd64, compiler, Git, patch and Python 3.12.
set -euo pipefail
[[ $# == 1 ]] || { echo 'usage: build-tmu-ab.sh EXACT_OMEGA019_CHECKOUT' >&2; exit 2; }
repo=$(realpath "$1"); here=$(cd "$(dirname "$0")" && pwd)
test "$(git -C "$repo" rev-parse HEAD)" = 26a78bd6ee778a40bc06dcc0321feec9a4462370
bash "$here/provision-debian.sh"
python -m venv --system-site-packages tools
tools/bin/pip install ninja==1.13.0 meson==1.10.1 pycotap==1.3.1 qemu.qmp==0.0.6
export PATH="$PWD/tools/bin:$PWD/sysroot/usr/bin:$PATH"
export PKG_CONFIG_LIBDIR="$PWD/sysroot/usr/lib/x86_64-linux-gnu/pkgconfig:$PWD/sysroot/usr/share/pkgconfig"
export PKG_CONFIG_SYSROOT_DIR="$PWD/sysroot"
export LD_LIBRARY_PATH="$PWD/sysroot/usr/lib/x86_64-linux-gnu"
curl -fsSL --retry 2 https://deb.debian.org/debian/pool/main/q/qemu/qemu_11.1.4+ds.orig.tar.xz -o qemu.tar.xz
echo '7997a86f528bfe016c4f6446a2a991e86ac66d5e7d45824109b561c4a18e997a  qemu.tar.xz' | sha256sum -c -
tar xf qemu.tar.xz
mkdir ab2
cd ab2
../qemu-11.1.4/configure --target-list=sh4-softmmu --without-default-features --enable-tcg --enable-pixman --disable-fdt --disable-docs --disable-werror --disable-install-blobs --extra-ldflags="-Wl,-rpath-link,$LD_LIBRARY_PATH" >../configure-ab2.log 2>&1
ninja -j8 qemu-system-sh4 >../stock.log 2>&1
cp qemu-system-sh4 ../qemu-stock
echo '55bfbc737a1e3dd316d18436425b745e63a57ff60c213dc53556c11e3adea959  ../qemu-11.1.4/hw/timer/sh_timer.c' | sha256sum -c -
patch -d ../qemu-11.1.4 -p1 < "$repo/research/omega-native-open-blocker-001/omega_absolute_019/platform/qemu-tmu-pending-candidate.patch"
ninja -j8 qemu-system-sh4 >../patched.log 2>&1
cp qemu-system-sh4 ../qemu-patched
cd ..
sha256sum qemu-stock qemu-patched
