S8 | Can reverse numerical steps be explained exclusively by junctions, multiple S8 rows on a single edge, parallel edges or identical intervals?

Run with repository root and evidence/omega-final-execution/address on PYTHONPATH:
python3 -B test_isolate.py
python3 -B isolate.py BNLZ.MP0 CEZ.MP0 SCZ.MP0

The two historical negative cohorts are unchanged (local parcel windows [3072,3584) and [4608,5120), respectively 143 consecutive and 43 mirrored). The new filter counts all S5 incidences on the local seam node, including incident edges going to another parcel, and every S8 row on each of the two edges, regardless of RD. It requires exactly two incidences, one S8 row per edge, distinct far local node IDs, and nonidentical unordered numerical intervals. Even this joint filter leaves 11 (5/5/1) and 1 (0/1/0) counterexamples in the three originals. Thus those four exclusions together do not restore a universal numerical join. Scope: parcel-local physical incidence, not global road degree, address semantics, or proof of stock lookup. SHA-256 pins input and ordered strict witness identities (parcel, node, two row ordinals); no address values distributed. Synthetic tests exercise filtering only.
