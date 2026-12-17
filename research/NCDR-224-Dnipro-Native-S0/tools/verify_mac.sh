#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
euz="${1:?Pass path to original EUZ.MP0}"
export NCDR_MP0="$euz" NCDR_REAL_MP0="$euz"
./ncdr test
./ncdr inspect "$euz"
./ncdr --evidence-dir evidence verify "$euz"
./ncdr --evidence-dir evidence block inspect "$euz" --id 2738
./ncdr --evidence-dir evidence graph inspect "$euz" --block 2738 --id edge:190
