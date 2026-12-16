# S8 versus interparcel S5 copies

Use the FINAL EXECUTION source tree (including its address directory):
```sh
export PYTHONPATH="$TREE/evidence/omega-final-execution/address:$TREE"
python3 -B -m unittest -v test_s8_mirror
python3 -B s8_mirror.py 512 "$BNLZ" "$CEZ" "$SCZ" > repeat.json
cmp MIRROR.json repeat.json
```

Only the first 512 parcels of each pinned MP0 are read after container parsing.
Candidate pairs require distinct parcels, opposite local ownership, two distinct
endpoints with exactly one primary node per coordinate in the sample, two
copies and identical length words. Matching does not use S8 or RD.
S8 comparison ignores local S5 ordinal (parcel-specific), requires zero tags
and compares the multisets of (RD ordinal, full second word), not byte order.
The bit-field split retains all 32 bits. Of 507 pairs, 226 nonempty agreed,
281 had no S8 on either copy. All 507 had aligned stored orientation, so the
alternative reversal transform (swap selectors and reverse candidate span) is
tested on synthetic inputs only. No rule for reversed stock copies follows.
Excluded counts are coordinate groups, not edges. Sample uniqueness is not
global source identity. No Siemens runtime, house numbering or city S8 claim.
