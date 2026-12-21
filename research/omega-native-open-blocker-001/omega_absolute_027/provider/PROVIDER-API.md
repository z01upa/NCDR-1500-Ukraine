# RESOURCE-PROVIDER-v3 · OMEGA 027 LAB

The new subscriber opens the **physical bytes produced by the other lanes**. No lookup or callback can silently fall back to a geometry database. All region members use the unchanged O26 `Catalog` → `EditionSession` (source pins checked at load). O27 adds keyed contiguous extents, two streams with independent cursors, cross-producer admission and physical S5/FEA consumers. No DATA.PACK produced here is an MP0, installable mapping medium, proof of authenticity, or a run of the OEM.

**Trust boundary.** Start with approved, independently identified producer manifests. `collect` checks profile, exact geometry/vs logical geometry, layout and transitive S7→MP0/civic/replica cross-links, and supplies the producers' byte hashes. `collect_policy` binds original input SHA and logical geometry digest, not SQLite file SHA. At `pack`, every declared member is streamed in 1 MiB blocks and checked before publication. Merely hashing arbitrary inputs at entry does not qualify them. The independent master reopens and checks actual fields against pinned geometry and the unchanged civic controls. Pack output is private; only source, receipts and hashes belong in Git.

**API (Python 3.11+, Linux).**

```python
cohort = collect(mp_dir, civic_dir, s7_dir, view_manifest, view_idx, cells, producer_pins)
cohort = collect_replica(cohort, replicas_dir, owner_replica_receipt_sha)
cohort = collect_policy(cohort, policy_manifest, policy_cas_dir, policy_receipt_sha, ledger)
pin = pack(repo, new_private_dir, *cohort)
with Bundle(repo, new_private_dir, pin) as b:
    with b.open('MP0.S5') as f: first_detached_record = read_s5(f, 0)
    with b.open('FEA.VIEW') as i, b.open('FEA.CELLS') as w:
        v = View(i,w)
        hits, metrics = v.query(v.rows[len(v.rows)//2][5])
```

Import `collect*` from `collect_027`, `Bundle`, `pack`, `read_s5`, `scan` from `regional_session_027` and `View` from sibling navigation/`view_027.py`. `b.keys(), b.stat(key), b.bind(key), b.open(key_or_binding)`; `stat` returns offset, size, SHA. File operations: read, readinto, tell, SET/CUR/END seek within the member, close; logical bindings are not transferable to another edition even if payloads are identical. Open handles retain the snapshot if the caller closes the bundle. Missing keys raise FileNotFoundError. `scan(b,chunk)` iterates every admitted virtual member on two independent handles and checks it against the declared SHA. The full producer qualification additionally uses a third direct reader. For large resources stream bounded reads rather than requesting `read()` of the whole resource. The set has at most 100,000 members and a 16-MiB metadata cap, not a 16-MiB resource size limit. Private disk must allow the original components, packed bytes, and O26 temporary snapshot; independent opens duplicate descriptors, not files. O27 does not replace O26's durable master store. A new pack requires a fresh private path.

**Source conditions.** For regional runs, the historic civic members establish only the frozen reference domains. Availability in a cohort is *not* evidence of a current local address, car entrance, S8 or relation encoding. In Dnipro and Kryvyi Rih the S7 inventory is present but contains **zero records**. The union is a union of windows, not a continuous road corridor. Caps, missing records and unknowns do not create permissions.

**Original offline path.** `Original(repo, local_licensed_BeNeLux_image, scoped_keys)` offers `open/stat/keys` via O26's exact-pinned disc and catalog only. No image was supplied in this campaign: O26's original 23-file namespace and p80 result are carried, not represented as new tests. No stock W32A/FILESYS, CDFS, Data Manager or live Atlas/RouteCalculation is reported. SDK source channel findings are in SDK-STATUS-027.json. No file from a proprietary SDK, disc, or ROM belongs in these artifacts.

### Reproduce

Run from the new provider directory with the baseline checkout and authorized private inputs. The CWD is not the dot's private execution workspace; substitute your own absolute paths.

```sh
OMEGA_BASE="$BASE" python3 -B test_regional_session_027.py
python3 -B city_handoff_027.py "$BASE" "$CITY_GEOMETRY" "$TMP/city.NON_DRIVABLE" \
    --mp0-a "$MP0_A" --mp0-b "$MP0_B" --civic-a "$CIVIC_A" --civic-b "$CIVIC_B" --s7-a "$S7_A" --s7-b "$S7_B"
python3 -B qualify_cohort_027.py "$BASE" "$TMP/city.NON_DRIVABLE/a-source.json" "$TMP/fresh.NON_DRIVABLE"
python3 -B regional_session_027.py "$BASE" "$TMP/city.NON_DRIVABLE/cohort-a.NON_DRIVABLE" "$PIN_A" scan
python3 -B negative_cohorts_027.py "$BASE" "$SPEC_A" "$SPEC_B" "$DIR_A" "$PIN_A" "$DIR_B" "$PIN_B"
```

`negative_cohorts` requires physically nonempty S7 (e.g. H26). Base commit 612bca6181f3af04b43d6548c45cf0c4675837d2. For independent expected pins see H26-EXTENDED-{A,B}.json and DATED-COHORTS-027.json. Use exact producer manifest bytes. Equivalent pretty-printing changes pins; use semantic comparison only where explicitly warranted. See the master CLI for end-to-end generation and independent acceptance. Test timings and peak RSS are observations, not inputs to edition pins.

**Measured:** H26 and the four dated city pairs; separately named H26 intermediates are stages of the same integration, **not additional profiles/tests**. Six focused API checks; eleven explicit real-edition negative controls (not OEM tests). See PROVIDER-CONFORMANCE-027.json. No release ISO or physical change. BLOCKER 001 / NO_GO.
