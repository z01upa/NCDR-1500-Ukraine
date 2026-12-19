#!/bin/sh
# Launch two fresh detached experiment builds only; no whole MP0, ISO,
# resource-set promotion, native-provider, or renderer is produced here.
set -eu
umask 077
if [ "$#" -ne 7 ]; then
    echo "usage: sh $0 CHECKOUT MF002_ZIP ADDRESSED_ROM MP0_WRITER FEA_WRITER MF003_SCALE_OVERLAY NEW_OUT" >&2
    exit 2
fi
here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
checkout=$(realpath -e -- "$1")
zip_path=$(realpath -e -- "$2")
rom=$(realpath -e -- "$3")
mp0_writer=$(realpath -e -- "$4")
fea_writer=$(realpath -e -- "$5")
fea_reference=$(realpath -e -- "$6")
[ "$(git -C "$checkout" rev-parse HEAD)" = 6c00268ea6423cbab9f8a1bbf7aee814f4fbdb47 ]
mkdir -- "$7"
out=$(realpath -e -- "$7")
export PYTHONDONTWRITEBYTECODE=1 LC_ALL=C TZ=UTC
name=MF004-FEA-FORMAT-FIELDS-ONLY.NON_DRIVABLE.fealab
for run in A B; do
    seed=337
    if [ "$run" = B ]; then seed=719; fi
    mkdir -- "$out/$run" "$out/$run/fea"
    (
        cd "$out/$run"
        test ! -e offline.mp0-header-probe
        PYTHONHASHSEED=$seed python -B "$mp0_writer" --repo "$checkout" \
            --output offline.mp0-header-probe > mp0-writer.json
        PYTHONHASHSEED=$seed python -B "$fea_writer" build --repo "$checkout" \
            --addressed-rom "$rom" --transaction-zip "$zip_path" \
            --output-directory fea > fea-writer.json
    )
done
cmp "$out/A/mp0-writer.json" "$out/B/mp0-writer.json"
cmp "$out/A/fea-writer.json" "$out/B/fea-writer.json"
python -B "$here/mf004_independent_validation.py" detached \
    "$checkout/research/omega-native-open-blocker-001/map_factory_002/H26.MAP-FACTORY-002.NON_DRIVABLE.MP0.lab" \
    "$out/A/offline.mp0-header-probe" "$out/B/offline.mp0-header-probe" \
    "$fea_reference" "$out/A/fea/$name" "$out/B/fea/$name" \
    > "$out/OFFLINE-BYTE-RECEIPT.json"
cat "$out/OFFLINE-BYTE-RECEIPT.json"
