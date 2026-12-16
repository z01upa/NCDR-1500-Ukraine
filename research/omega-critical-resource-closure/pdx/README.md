### Secondary PDX: loss after removing city fields (category 8231 only)

New hypothesis: for each multi-city XY, removing city_key and the city string from each primary row leaves identical **multisets** across cities, including multiplicities, phone, address, number candidate, name and all three trailer fields. Compare each omitted city separately with the retained one, not just one row per coordinate. Reject partial groups and foreign secondary rows.

Confirmed on BNLZ/CEZ/SCZ: 455 + 224 + 301 multi-city coordinates, 458 + 238 + 420 omitted rows. All 1,116 omissions have a retained equivalent under this projection. This includes groups containing multiple distinct POIs. Thus the reduced index loses city alternatives, but in this sample no remaining payload within the per-city comparison. A rule using only those equal multisets cannot distinguish the chosen city. This does not determine the winner, extend to other categories, explain unrelated header fields or authorize a writer.

Run test locally with python3 -B -m unittest in this directory. For controlled originals put the repository root, evidence/omega-genesis/pdx_reader and research/omega-address-e2e-convergence/transport on PYTHONPATH and run python3 -B city_projection.py BNLZ.PDX CEZ.PDX SCZ.PDX with local paths. No stock rows exported.
