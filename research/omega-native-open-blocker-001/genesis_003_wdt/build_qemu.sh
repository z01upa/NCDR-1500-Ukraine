#!/bin/sh
# Fresh, exact QEMU v10.0.13 SH4-only build. No OEM bytes or target access.
set -eu
if [ "$#" -ne 2 ]; then
    echo "usage: $0 NEW_BUILD_ROOT PATCH_FILE" >&2
    exit 2
fi
test ! -e "$1" || { echo "use a new build directory" >&2; exit 2; }
patch=$(realpath "$2")
mkdir -p "$1"
work=$(cd "$1" && pwd)
src="$work/qemu"
pin=98f88efe8f07067667b8d9b1a5ce9551d34036c1
git clone --depth 1 --branch v10.0.13 https://github.com/qemu/qemu.git "$src"
test "$(git -C "$src" rev-parse HEAD)" = "$pin"
for s in dtc keycodemapdb berkeley-softfloat-3 berkeley-testfloat-3; do
    sub="$src/subprojects/$s"
    rev=$(sed -n 's/^revision = //p' "$sub.wrap")
    test -n "$rev"
    git init -q "$sub"
    git -C "$sub" fetch -q --depth 1 "https://github.com/qemu/$s.git" "$rev"
    git -C "$sub" checkout -q --detach FETCH_HEAD
    test "$(git -C "$sub" rev-parse HEAD)" = "$rev"
    overlay="$src/subprojects/packagefiles/$s"
    if [ -d "$overlay" ]; then cp -a "$overlay/." "$sub/"; fi
done
git -C "$src" apply --check "$patch"
git -C "$src" apply "$patch"
git -C "$src" diff --check
mkdir "$work/build"
cd "$work/build"
"$src/configure" --target-list=sh4-softmmu --disable-docs \
    --disable-download --without-default-features --enable-tcg --disable-werror \
    --disable-debug-info --enable-fdt=internal --disable-plugins \
    --python="$(command -v python3)" --ninja="$(command -v ninja)"
ninja -j "${JOBS:-$(getconf _NPROCESSORS_ONLN)}" qemu-system-sh4
./qemu-system-sh4 --version
printf 'Built: %s\n' "$work/build/qemu-system-sh4"

