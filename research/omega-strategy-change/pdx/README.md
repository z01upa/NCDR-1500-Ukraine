# Secondary city selection: cross-category prediction

Freeze the observed winner in category 8231 per (database, exact XY, exact candidate city-key set). Test this lookup only against *other* categories with the identical pair of XY and candidate set. No match means abstain. No fitting or weight search. Empty, multiple or conflicting retained city sets count as misses; foreign cities at evaluated multi-city positions are invalid. This measures city-set identity, not record multiplicity.

156 locations transfer to 204 other-category comparisons, all matching; seven non-minimum comparisons in SCZ distinguish this transfer from simply picking the lowest key. They need not be seven distinct locations. Categories may share a common source POI: they are held-out categories, not statistically independent locations. BNLZ/CEZ are nondiscriminating against the minimum rule on these matches. Evidence supports investigating shared locality ownership instead of independent category ranking. This does not identify a rule for a new location, establish header semantics or authorize PDX generation.

Set PYTHONPATH to repository root and evidence/omega-genesis/pdx_reader. Run python3 -B transfer.py BNLZ.PDX CEZ.PDX SCZ.PDX with private inputs; compare stdout to TRANSFER.json. Offline tests: python3 -B -m unittest.
