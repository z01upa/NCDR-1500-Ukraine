# Explicit IL tail and raw RD-name differential

The independent checker compares each explicit IL string (record +11 to first NUL) to the raw RD name slot (+24 length 36, to first NUL), keyed separately by target, owner and target-plus-one. Across 2,667,163 rows on pinned BNLZ, CEZ and SCZ original datasets, every IL string is nonempty and every byte at +8, +9 and +10 is zero. Test this as an observed original profile, not a universal extension restriction.

Exact target matches: 569,703. Testing prefix rather than equality adds no matches. Exact owner: 1,174. Neighbor ordinal: 1,364. The much larger target match strongly distinguishes direction, but the remaining 2,097,460 rows rule out blindly copying raw target RD names. This does not resolve possible alternate-label selection through RL, region or context, nor does it demonstrate native search.

Run `PYTHONPATH=/path/to/project python3 -B labels.py "$BNL_DB" "$CE_DB" "$SC_DB"` and `PYTHONPATH=/path/to/project python3 -B -m unittest -v` from this directory. Aggregate output contains only counts and hashes, not stock names.
