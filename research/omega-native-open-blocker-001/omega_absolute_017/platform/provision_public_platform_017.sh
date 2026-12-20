#!/usr/bin/env bash
# Prep only the exact, previously signed and pinned Debian toolchain.
set -euo pipefail
if (($# != 1)); then
  echo "usage: $0 FRESH_PRIVATE_DIRECTORY" >&2
  exit 2
fi
P=$(cd "$(dirname "$0")" && pwd)
mkdir -- "$1"; W=$(realpath "$1")
mkdir "$W"/{packages,stock10,stock11}
while read -r release pin file; do
  dest="$W/packages/${file##*/}"
  curl -fsSL --max-time 120 "https://deb.debian.org/debian/$file" -o "$dest"
  printf '%s  %s\n' "$pin" "$dest" | sha256sum -c -
  dpkg-deb -x "$dest" "$W/$release"
done < "$P/DEBIAN-PLATFORM-PINS-017.txt"
