# Explicit IOF owner geometric dependency

An explicit IOF row ordinal indexes the owner RD record; IL +0 indexes the target. For each packed IL physical S4 head, independently read its S0 coordinate and test containment in the closed RD rectangle defined by LE s32 anchor X/Y and deltas X/Y at RD +8. Negative deltas are normalized by min/max before testing. Test successor owner and target ordinals as alternative unshifted geometry controls.

All 2,667,163 explicit heads in BNLZ, CEZ and SCZ fall in the RD owner rectangle. 2,667,136 fall in the target rectangle; all 27 exceptions are on CEZ. Owner+1 matches 726,201; both shifted rectangles match 215,042. This validates precise owner identity and provides a stock-profile owner containment check, not a sufficient intersection selection rule. Do not require target containment, infer an implicit list, or claim native acceptance. Pure point rectangle count is zero among both modes on these samples, and cannot distinguish modes.

From this directory with the project root in PYTHONPATH run `python3 -B owner.py "$BNL_DB" "$CE_DB" "$SC_DB"` and `python3 -B -m unittest -v`. The aggregate report pins each file by SHA-256.

OWNER2.json matches the current script and additionally records a same-RD-first-word control. Exact grouping disagrees for hundreds of thousands of actual pairs and is therefore not a rejecting test.
