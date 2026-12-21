# OMEGA 025 · MAP FACTORY v2.0 LAB engineering preview

**BLOCKER 001 / NO_GO.** This is a neutral, non-drivable source/geometry/civic/policy/visual pipeline, not an NCDR media writer. Confirm the immediate OMEGA 024 baseline *before* integration. The engineering fallback is OMEGA 023, `bc5c6e368c446a980572bd31c7e8dd1705e39399`; it is not renamed 024. No conditional device observation is asserted by the software.

## Reproduce A–G

Use Linux/POSIX, Python ≥3.11, SQLite with JSON, Pillow, fontTools and DejaVuSans.ttf. For PBF supply the qualified osmium dependency from the historical O23 recipe. Source files, search databases, indices and authenticated original assets belong in private storage. Do not publish them with the receipts. Below `B` is the checkout containing the verified historical dependencies and `C` is the new campaign directory. For a detached copy set `OMEGA_BASE=$B`. Use a non-symlinked, writable absolute work directory; source and compiled stores have different identifiers.

```sh
export B="$(git rev-parse --show-toplevel)" OMEGA_BASE="$(git rev-parse --show-toplevel)"
C="$B/research/omega-native-open-blocker-001/omega_absolute_025"
M="$C/master/master_cli.py"
S="$B/research/omega-native-open-blocker-001/omega_absolute_023"
# Set W to a NEW private real directory and H26 to exact pinned H26-exact.osm.
# Do not use an unverified substitute for H26 or the dated country file.
python -B "$M" source-import --source "$H26" --manifest "$S/integration/H26-SOURCE-MANIFEST-023.json" --store "$W/H26.SOURCE.NON_DRIVABLE"
python -B "$M" source-verify --store "$W/H26.SOURCE.NON_DRIVABLE"
python -B "$M" source-index "$W/H26.SOURCE.NON_DRIVABLE" > "$W/source-index.json"
I=$(python -c 'import json,sys;print(json.load(open(sys.argv[1]))["index"])' "$W/source-index.json")
python -B "$M" region-extract "$I" "$W/bounded.sqlite" --bbox 362245000 500176000 362260000 500190000
ID=$(sha256sum "$W/bounded.sqlite" | cut -d' ' -f1)
for side in A B; do
  python -B "$M" compile --index "$W/bounded.sqlite" --index-pin "$ID" --profile kosmichna --store "$W/$side.FACTORY.NON_DRIVABLE" > "$W/$side.json" || exit 1
  python -B "$M" verify-generation "$W/$side.FACTORY.NON_DRIVABLE" --deep || exit 1
done
python -B "$M" compare "$W/A.FACTORY.NON_DRIVABLE" "$W/B.FACTORY.NON_DRIVABLE"
python -B "$C/master/replay_master.py" "$W/bounded.sqlite" "$W/new-fault-replay"
python -B "$M" readiness
python -B "$M" oem-status
python -B "$M" release-guard; test "$?" -eq 3
```

The archival Kosmichna control **is not** the 19 Dec national snapshot. For a dated source supply the PBF provenance manifest and independently verified SHA; a bounded extract must have its own pin, selection and member-closure evidence. Do not build a nationwide SQLite index without a disk budget. Geographic rectangles are not city boundaries. `region-extract` keeps bbox nodes, whole incident ways, touching restriction relations and their recursively referenced descendants; dangling references absent from the parent are retained and counted. It does **not** claim enclosing polygons or segments crossing the window with no in-box vertex. The geometry builder can alternatively scan a supplied full index and uses a separate segment–rectangle intersection rule. Never substitute these inclusion rules for one another.

## Six functional levels

| Layer | Implementations and dispatch | Actual result / independent check |
|---|---|---|
| Source | inherited O23 streaming CAS `source-import`, `source-verify`, `source-index`; new `region-extract` | Exact raw source bytes retained in source store; disk index tracks original tags, references, versions. Regional derivation records parent SHA, derived logical pin and missing-parent count, not a second national PBF. |
| Geometry | `geometry-build`, `geometry-verify`, `geometry.neutral_geometry_025.build/rebind/verify` | True E7 geometry, typed OSM node IDs, separate logical and physical keys and purpose-bound spherical mm. Independent readback, not Siemens S5 meters or routing costs. |
| Resource | `address-build`, `address-search`, `resources-build`, `resources-verify` | Search terms, typed road/name table, edition-bound resource manifest; no invented S8 or wire format. Separate LAB replay uses historical wire builders on qualified LAB profiles only. |
| Navigation | `semantics-build`, `semantics-verify`, `navigation-policy`, `navigation-validate`, `render` | Exact selected restrictions and ordered members; directed local-source oracle identifies explicit violations and unresolved conditions. Diagnostic PNG carries provenance and LAB/NON_DRIVABLE banner; never Atlas. |
| OEM | `offline-verify`, `oem-status` | Separate host double-open adapter; native attempts, SDK qualification and board prerequisites live in provider/platform reports. Missing live evidence is not a successful run. |
| Acceptance | `compile`, `verify-generation --deep`, `compare`, `recover`, `readiness`, `release-guard` | Verified outputs, historical 31/17 crosswalk and exact evidence SHA. No untrusted input file can enable ISO generation: no writer exists. |

`compile` takes a separately pinned SQLite index created by the source stage. It never interprets the index SHA, regional logical SHA, source file SHA, diagnostic geometry SHA or a PNG SHA as interchangeable. The *whole* source branch remains separate from the compiled branch. The compiled store locks its directory inode, stages unpublished outputs, audits complete objects, seals the generation and then atomically changes ACTIVE. `recover` reports owned abandoned transactions; `--apply` removes these only, not active generations. A corrupt live object is refused, not repaired or overwritten with new bytes. To recover from actual disk corruption restore exact trusted objects or build in a fresh store. No blanket removal of other directories or automatic live-generation pruning.

## API and artifacts

Import `master_cli` from this directory. Primary API: `packstore(store,index,index_pin,profile,bbox=None,layout="xy",tile=50000,reserve=16777216)`, `check(store,generation=None,deep=True)`, `diff(left,right,g1=None,g2=None)`. A successful compile returns a generation ID, re-used stages, refinements and the physical SHA/size for every object. Resolve a logical member via `STORE/objects/<objects[name].sha256>`; metadata and PNG may be copied privately to a readable filename. Example:

```sh
obj() { python -c 'import json,sys; print(json.load(open(sys.argv[1]))["objects"][sys.argv[2]]["sha256"])' "$W/A.json" "$1"; }
D="$W/A.FACTORY.NON_DRIVABLE/objects"
python -B "$M" address-search "$D/$(obj addresses.sqlite)" --street 'Космічна' --prefix --limit 10
cp "$D/$(obj diagnostic.png)" "$W/Kosmichna.LAB.NON_DRIVABLE.png"
python -B "$M" semantics-verify "$D/$(obj geometry.sqlite)" "$D/$(obj policy.jsonl)"
```

A name lookup returns source search claims, not an automotive destination. Empty results are legitimate; use `--help` for search keys and match options. Source mutators in `replay_master.py` affect **only private copies**, expressly marked fixtures; they are not edits to OpenStreetMap or evidence of a real change on a street. Tests compare clean vs incremental generations, same-geometry/restriction-only, civic-only, simultaneous independent clean stores, ENOSPC, wrong index pin, corrupt owned object, abrupt process death before publishing and staged recovery. No multiplication by historical test counts.

Future media acceptance still requires a qualified board/toolchain, genuine W32A read, original native mount, authentic Data Manager resources, Siemens route/Atlas, adequately audited author resources and independently witnessed stationary acceptance. The checked-in OMEGA 012 original-media protocol remains authoritative; no firmware operation or driving experiment is prescribed here.

**Selective updates.** Restriction-only changes with the same geometry projection copy and reseal the unchanged segment, parcel and physical tables; if the civic projection is unchanged, all prior civic entries and terms are used. An unrelated civic edit reuses the sealed policy ledger; unchanged rendered pixels can be rebound only after matching logical-coordinate/name projection, font, camera and code. New source identity legitimately changes derived SQLite metadata and PNG provenance; byte-identical *all* files across different input source editions is **not** expected. Canonical physical DB normalization proved exact equality between a cold build of each fixture edition and selective regeneration of the same edition. Unchanged complete inputs trigger zero stages. Some edition-dependent manifests and audits deliberately reread input and reissue; this is not full per-OSM-object incremental compilation.

`component_inventory.py "$B"` independently regenerates the historical Python inventory (path, class, SHA); loading an old probe is not evidence it executed. The sources in a historical checkout are different from what is available on a connected vehicle. `--deep` cross-checks provider snapshots, semantic JSONL against source-policy tables, actual restriction-oracle results, resource links, marks and fresh-rendered pixels.

### Dated country and five real profiles

Generate the verified 33,660,910-byte regional union PBF and its O23 index using `geometry/national_windows.py` from the separately supplied 888,141,800-byte national PBF. Follow the geometry lane's requirements for osmium and the O23 Python modules. Then:

```sh
python -B "$C/master/bench_regions.py" "$UNION/windows.sqlite" "$UNION/source-completeness.json" "$W/fresh-dated-twins" > "$W/regional-results.json"
python -B "$C/master/search_demo.py" "$W/fresh-dated-twins/dnipro-A.FACTORY.NON_DRIVABLE" 'Дніпро'
```

The serial profile schedule runs two separate clean processes at a time; `parallel_profiles.py` supports disjoint subsets in one new workspace for larger machines. Do not schedule the same profile in two workers. In the parallel campaign, the first two profiles wrote `checkpoint.json`, remaining workers wrote distinct `PROFILE.profile.json` receipts and `collect_profiles.py WORK` independently checked both generations for **all five** against their receipts. `multiregion-windows` is the union of four city rectangles, **not** an intercity corridor. Each deep check rebuilds the output visual and source-rule audit, then independently opens resource links. RSS is peak Linux KiB for the individual clean compiler subprocess, not the team's aggregate. Store size includes the small manifests. Do not publish civic databases, source archives, original licensed files or private inputs.

### Physical layout counterexample

Compile the same archived Kosmichna control using two different new stores and `--layout xy` versus `--layout xy-reverse`. `compare_layouts.py STORE_A STORE_B` compares sorted logical and physical row streams, civic claims, source-qualified policies, label text and rendered pixels. Different physical keys are allowed only at the physical layer; matching pixels alone are insufficient.
