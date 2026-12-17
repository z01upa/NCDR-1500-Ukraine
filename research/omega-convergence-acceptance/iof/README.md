# IOF implicit-count and IL reciprocal-key counterexamples

Three original datasets, SHA-256 pinned. This is structural evidence only; there is no candidate activation, stock execution, writer or manufactured reference.

Compare an implicit IOF row's low 15 bits with the count of explicit IL lists that target that row from distinct owners. Out of 3,086,359 implicit rows only 578,705 agree (261,404 nonzero matches); 32,808 are smaller and 2,474,846 are larger. Neither equality nor using the visible inward count as a guaranteed lower bound is valid. The high-bit flag is not itself sufficient to synthesize a list.

Without coordinate collapsing, compare actual reverse explicit IL records by owner and target ordinal. Of 959,622 directed records whose target also owns an explicit list, 770,758 have a reverse at the same packed key, 61,994 have a reverse at a different packed key, and 126,870 have no reverse. The other 1,707,541 explicit records target implicit rows. Do not auto-create reverse entries or reject an otherwise valid original on these hypotheses. Preserving direction and physical head identity is distinct from proving why a result appears in native search.

With the project root in PYTHONPATH run `python3 -B inverse.py "$BNL_DB" "$CE_DB" "$SC_DB"` and `python3 -B reciprocal_locations.py "$BNL_DB" "$CE_DB" "$SC_DB"`. Each DB contains original MP0, IOF and IL. From this directory run `python3 -B -m unittest -v`. No OEM payload is included.

The unequal reverse records represent 30,997 unordered pairs. Both keys always resolve to different S4 XY coordinates (0 identical), even though 23,615 pairs lie in the same parcel. This directly falsifies a duplicate-coordinate explanation for the observed reciprocal asymmetry.
