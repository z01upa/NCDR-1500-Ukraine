#!/usr/bin/env bash
set -euo pipefail
W=$PWD
mkdir -p apt/lists/partial apt/cache/archives/partial sysroot
printf 'deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg] https://deb.debian.org/debian trixie main\n' >apt/sources
a=(apt-get -o Dir::Etc::sourcelist="$W/apt/sources" -o Dir::Etc::sourceparts=- -o Dir::State::lists="$W/apt/lists" -o Dir::Cache="$W/apt/cache" -o Acquire::Languages=none)
"${a[@]}" update
(cd apt/cache/archives; "${a[@]}" download libgio-2.0-dev libglib2.0-0t64 libglib2.0-dev libpixman-1-dev libpixman-1-0 zlib1g-dev zlib1g libpcre2-dev libpcre2-8-0 libffi-dev libffi8 libmount-dev libmount1 libblkid-dev libblkid1 libselinux1-dev libselinux1 libsysprof-capture-4-dev libsepol-dev libsepol2 binutils-sh4-linux-gnu libzstd1 device-tree-compiler libfdt1; for d in *.deb; do dpkg-deb -x "$d" "$W/sysroot"; done)
