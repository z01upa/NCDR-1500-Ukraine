# MP0-NATIVE-COMPILER-027 • LAB / NON_DRIVABLE

**Scope.** This is a writer and an independent byte reader for *detached field ranges*, not an MP0 writer. It accepts only exact sealed OMEGA 025 geometry database digests listed in the pinned receipts. It does not emit stock file headers, map identities, a parcel catalog, blank-filled S4/S5 records, inferred access, masks, or an acceptance ISO.

* Each neutral **owner** supplies exactly one source logical occurrence. Source IDs, ordered endpoints, E7 coordinates and occurrence keys are retained. E5 uses ties-to-even. Distinct source nodes never merge merely because they share E5. If both ends quantize identically the edge is retained in the private hold table, never emitted as a zero-length field. Unsupported metric and arity domains are not expanded.
* In each owner panel the legacy S0 encoder writes monotone, sorted unique E5 coordinates; its independent reader recovers exact tuples. A neutral parcel may be split at a collision between different source IDs or the established 1,023-edge panel limit. An owner panel is not an accepted OEM parcel. Layout A uses ascending, B descending neutral physical traversal. No assumption of equivalence between observed S4 *coverage* in two differently partitioned layouts.
* Each S5 payload is eight actual little-endian bytes: the two local S0 slot indices followed by the confirmed 32-bit straight metric. This is only the prefix of a native record. Basis: pinned O26 writer and signed-off H26 integer coordinate metric. No class/access, turn masks, or record tail is manufactured. S4 transports a two-byte local point slot **lab framing**, then the native degree/side head, then the active uint16 arm indices with the stock head-to-arm pad omitted. Emission requires all incidences in this source view to be present at the same typed node, no other ID with its E5 in the source view, and degree one or two. This is not global source closure or permission.
* Private primary product: S0.body, S4.body, S5.body, slots.sqlite, BUILD.json. SQLite panels gives byte offsets/sizes; s0 maps panel-slot to typed node/E5; s5 maps owner slot to source key/way/oriented node pair; holds retains exact source E7 endpoints and reason. seam_occurrences gives neutral replica → owner bookkeeping, **not** a native seam key. replicate via replica_fields_027.py to produce *actual destination-local* S0 and S5 fields and verify every duplicate against the neutral replica position, both source IDs, metric and physical owner. No OEM reciprocal seam token or routable cross-panel permission is generated. Owner and replica files are different products.
* Independent reader rejects missing/overlapping bytes, missing edges/holds, disallowed S4, dangling arms, coordinate or metric drift, source and edition mix-ups. All metric rows checked with separately expressed floating formula; one deterministic sample per 257 edges also checked with the historical 65-digit Decimal reader. Exact fractional coordinate bound is one half E5 per axis; this is not an accuracy bound for source data or vehicle routing.
* The separate resource lane must resolve S7 street ownership and physical keys against these **owner slots**, not guess from shared spelling. Addressable S8 and S10 are not emitted here. No inferred turn/direction fields. Neither a source restriction mentioned on a way nor an E5 overlap binds a native transition. E5 audit explicitly distinguishes source-node identity and source E7 coincidence from visible geometry.

## Reproduce

Set BASE to checkout containing pinned O25/O26, GEO to a receipt-qualified private O25 geometry database, and WORK to a fresh private directory with space. On Linux/Python 3.11+:

    python -B bench_scale_027.py "$BASE" "$GEO" "$WORK/a.NON_DRIVABLE" --layout a
    python -B bench_scale_027.py "$BASE" "$GEO" "$WORK/b.NON_DRIVABLE" --layout b
    python -B scale_fields_027.py verify "$BASE" "$GEO" "$WORK/a.NON_DRIVABLE"
    python -B twins_027.py "$BASE" "$GEO" "$WORK/a.NON_DRIVABLE" "$WORK/b.NON_DRIVABLE"
    python -B replica_fields_027.py build "$BASE" "$GEO" "$WORK/a.NON_DRIVABLE" "$WORK/copies-a.NON_DRIVABLE"
    python -B replica_fields_027.py verify "$BASE" "$GEO" "$WORK/a.NON_DRIVABLE" "$WORK/copies-a.NON_DRIVABLE"
    python -B e5_audit_027.py "$BASE" "$GEO"

Keep raw OSM-derived indexes, fields and map data private. Source: © OpenStreetMap contributors, ODbL 1.0. The dated window union is not continuous intercity coverage. Physical acceptance remains **BLOCKER 001 / NO_GO**.

### Counterexample to a tempting E5 shortcut

The pinned historical `research/omega-convergence-city/topology/STOCK_METRIC_BOUND.json` (stock sample SHA-256 73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e) records eight *local* same-XY/different-key ends in 1,090,323 stock S5. The observed minimum word was 7 for this sample only. This refutes “equal XY always means one node” but does not tell us when a new short edge can be represented as such, whether a polyline or other fields mediate it, or what its metric or turn encoding should be. No new scan of the originals is counted. A coincident E7 pair and an E5 rounding collision are separately counted and have the same no-inferred-permission disposition. A viewer can omit a zero-length stroke while retaining both source nodes and the restriction ledger; the topology compiler cannot contract those IDs on that basis.

The strict H26 differential additionally requires the exact historical input archive (SHA in the receipt) and the pinned author MP0; the historical MP0 itself is not republished. For each same-way, same-ordinal and identically oriented source-node occurrence this reads every historical physical copy and compares actual decoded E5 ends and the stored metric to the actual fresh S5 prefix. Changed typed endpoints or geometry do not transfer an earlier witness. This does not certify present-day road permissions.

    python -B historical_s5_027.py "$BASE" "$H26_ARCHIVE" "$GEO" "$WORK/a.NON_DRIVABLE"
    python -B negative_readback_027.py "$BASE" "$GEO" "$WORK/a.NON_DRIVABLE" "$WORK/b.NON_DRIVABLE"

Independent transport controls rehash altered members, then require rejection when direction, S4 head, source ID, physical edition or readiness is wrong. Layout twins compare actual byte-level metrics for all logical keys; reproducibility is a *different* comparison (A vs fresh A, with all five physical/manifest files identical).
