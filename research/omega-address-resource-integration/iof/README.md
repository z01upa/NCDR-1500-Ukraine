# Read-only original IOF/IL and S8→S5 comparison

The join is a structural audit, not a writer or a substitute for stock registration, address search, DB CoLocation, points on geometry or routing legality. Three original regional datasets were pinned by SHA-256 for all four roles. No original payload is included.

* Read RD's counted 60-byte records; require the IOF table to have exactly the same ordinal domain and bound S8's first u32 to this domain.
* Validate explicit IOF spans against IL. The IOF row names an owner ordinal; an IL leading u32 names a distinct target ordinal. The next u32, divided by 4096, resolves to a parcel and physical S4 head.
* Resolve each local S8 S5 ordinal, take its local S4 endpoint(s), and associate the S8 ordinal at each endpoint. Foreign endpoints are deliberately not guessed from coordinates.
* For each explicit IL record, test whether its S4 head has local incident S5s labelled by both owner and target. Compare with the immediate succeeding physical ordinal, which may be a continuation or out of range. The counterfactual checks both discoverability and location specificity; it is not a statistical independence claim.

| Region | S8 rows in-domain | Explicit IL records | Both local labels | Both at ordinal +1 | Neither at original |
|---|---:|---:|---:|---:|---:|
| BNLZ | 2,037,899 | 536,629 | 249,589 | 1,446 | 105,190 |
| CEZ | 4,199,579 | 1,246,112 | 338,124 | 1,507 | 526,064 |
| SCZ | 3,893,954 | 884,422 | 370,939 | 1,023 | 161,589 |
| Total | 10,131,432 | 2,667,163 | 958,652 | 3,976 | 792,843 |

The two-name association is substantial and location-specific, but a rule requiring both labels is contradicted by original data. Do not use it as a rejecting release validator or synthesize missing RD/IOF/IL entries from it. Implicit lists, remote endpoint joins, complete IL generation and stock acceptance remain open.

From the project root put the directory with these scripts and the project root on Python's import path. Run `python3 -B path/to/join.py "$BNL_DB" "$CE_DB" "$SC_DB"`, where each path contains exactly one original MP0, RD, IOF, and IL. Compare output to JOIN.json. From the script directory, with the project root on PYTHONPATH, run `python3 -B -m unittest -v`. The independent fixture controls reject wrong spans, self- and duplicate-targets, out-of-range ordinals, trailing bytes, and malformed S5/S8 bounds.
