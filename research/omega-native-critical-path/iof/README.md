From MAP FACTORY root, with original paired IOF and IL files beside MP0:

    PYTHONPATH="$PWD" python3.12 -B "$IOF/il_heads.py" "$BNLZ" "$CEZ" "$SCZ" > replay.json
    cmp replay.json "$IOF/HEADS.json"

The unaligned word at +4 from each explicit variable-length IL record resolves as a 20:12 MP0 parcel/S4-head key on the three tested maps. IOF owners and IL targets are zero-based list indices here. Explicit lists must span IL contiguously from 94 to EOF with unique non-self targets within each list. Zero-pointer implicit owners are checked for flag only. These are bounded profile checks, not universal writer rules. Require bad=0 in JSON; a shifted key can still hit another legal head, so validate junction identity separately. No stock search, implicit list expansion or driving permissions inferred.
