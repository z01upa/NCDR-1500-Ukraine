#!/usr/bin/env bash
# Repeat bounded Atlas numerics without creating or writing any media.
set -euo pipefail
if (($# != 3)); then
    printf 'Usage: %s EXACT_014_REPO PINNED_MODULES OWNED_CD_7184\n' "$0" >&2
    exit 2
fi
here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(realpath "$1")
mods=$(realpath "$2")
iso=$(realpath "$3")
py=${PYTHON:-python}
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
export PYTHONDONTWRITEBYTECODE=1
(cd "$here"; sha256sum --status -c SHA256-ATLAS-015.txt; "$py" -B -Werror -m unittest -v test_atlas_l15)
for seed in 241 853; do
    for pair in atlas_l15:ATLAS-LABEL-015 atlas_context_015:ATLAS-CONTEXT-015; do
        cli=${pair%:*}; title=${pair#*:}
        PYTHONHASHSEED="$seed" "$py" -B "$here/$cli.py" --repo "$repo" --modules "$mods" --original "$iso" > "$d/$title-$seed.json"
        cmp "$d/$title-$seed.json" "$here/$title.json"
    done
    echo "Both genuine bounded stock receipts matched seed=$seed"
done
set +e
"$py" -B "$here/atlas_l15.py" --repo "$repo" --modules "$mods" --original "$here/ATLAS-LABEL-015.json" >"$d/negative" 2>"$d/error"
r=$?
set -e
test "$r" -eq 2 && test ! -s "$d/negative"
grep -q 'wrong ISO edition' "$d/error"
echo "Wrong original rejected: exit 2, empty receipt"
sha256sum "$here/ATLAS-LABEL-015.json" "$here/ATLAS-CONTEXT-015.json" | sed 's|  .*/|  |'
