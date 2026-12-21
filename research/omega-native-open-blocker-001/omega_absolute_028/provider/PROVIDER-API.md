# RESOURCE-PROVIDER-028 / CONTAINER-READER-028

Host-only, read-only Python 3.11+ API. No live Windows CE session. This implementation uses the frozen O27 **Bundle → O26 EditionSession → Catalog**; each new open owns its own position in disk-backed snapshots. The scope is the **authored strict H26 straight-only MP0 family**, the authorized LAB ZIP1 layout and the O28 four-level held FEA. It is not a universal decoder for proprietary media.

| Entry point | Actual operation |
|---|---|
| `Provider(bundle).open_member(key[,expected_sha256])` | Opens physical bytes unchanged; initial admission streams the member against its manifest and optional external SHA. Missing keys fail. |
| `qualify(key,expected_sha256)` / `open_member(token)` | Returns/checks an opaque token bound to the exact manifest pin, member SHA, name and size. |
| `open_mp0(key,expected_sha256=pin,rd_count=count)` | Reads and validates physical catalogue, actual size, auxiliary area, root box and ordered physical extents independently of file-storage order. |
| `Reader.page(i)`, `section(i,k)`, `records(i,5 or 7)` | Read and inflate at most a single 65,535-byte logical parcel at once; verify its section directory, typed coordinates and incidence before exposing bytes. `audit()` visits all parcels and normalizes delta runs without normalizing S4/S5 control fields. |
| `open_zip1(key,expected_sha256=pin)` | Seek/read/readinto a logical compressed resource. Each cursor owns its cache of one 3,072-byte block; cross-block and EOF reads are bounded. |
| `open_fea(key,expected_sha256=pin).cell(level,index)` | Read exactly one graphics cell using a separately checked level/cell table. Unsupported framing, crossing a table or cell boundary, truncated/trailing compressed streams, and invalid sizes/counts fail. No Atlas context. |
| `bind_contract(edition_pin=…,geometry_sha256=…,layout=…,members=…)` | Validate the caller's independently supplied tuple. A member hash alone cannot distinguish editions with identical FEA bytes. |

MP0 S7 record is `(local_s5,tag,rd)`; S5 record is `(flags,opaque_4_bytes,a,b,length)`. Encodings of other MP0 families, populated S8/S10, release identities and route permissions are **not** inferred. MP0’s RD range alone is not a link to a physical RD file: the joint qualification reads the exact RD bytes of the qualified edition and verifies names/anchors against actual S7/S5 and FEA labels. The graphic directory index is not a drawing claim. Independent rendering is in the navigation lane.

**Fresh results.** Two new historical H26 re-encodings were read end-to-end: A has 82 compressed pages and B has 82 raw pages. Raw page digests differ, but ordered decoded coordinates, catalogue bounds and all remaining sections agree. Each has 116,090 physical S5; 44,204 S7; 2,976 physical RD names verified against a named S5 endpoint and a FEA label at its stated cell and ordinal. The five ZIP1 search files and direct RD are checked against separate readers with cross-block reads. Eight functional files plus two immutable metadata members are not ten stock roles. No real S8, road permission, onboard startup or native gate.

**I/O boundary.** Cold admission reads the whole physical pack to disk-backed snapshots and verifies hashes: this is not zero-I/O random access. Then directory indexing is bounded, MP0 queries read only a single stored page, and FEA queries a single selected cell. `ZipLogical.read(-1)` is the ordinary explicitly requested whole logical file; stream with a size for constant block memory. Full qualification uses independent test-oracle copies of small civic resources and a lookup of 2,976 label witnesses; the provider itself does not hold a whole map in RAM. `PROVIDER-SCALE-028.json` gives fresh per-process RSS/timing, without claiming OEM performance.

**Reproduce.** From this directory use the pinned prior checkout as `BASE`. Get the inputs by running the MP0, resources and navigation build procedures for the same physical layout. Set `MP`, `SEARCH`, `FEA`, `IDX` to its generated physical MP0, search directory, FEA and FEA index, respectively. Take `MP_PIN`, `SEARCH_PIN`, `IDX_PIN` from the corresponding published per-edition receipt; do not generate an expected pin from potentially changed input. `BUNDLE` must be a new path under a private existing directory.

```sh
python3 -B qualify_028.py --base "$BASE" --mp "$MP" --mp_pin "$MP_PIN" \
  --search "$SEARCH" --search_pin "$SEARCH_PIN" --fea "$FEA" --idx "$IDX" \
  --idx_pin "$IDX_PIN" --storage "$BUNDLE" > actual.json
PIN=$(python3 -c 'import json;print(json.load(open("actual.json"))["edition_pin"])')
python3 -B resource_provider_028.py "$BASE" "$BUNDLE" "$PIN" mp0-audit MP0 "$MP_PIN" 2976
python3 -B resource_provider_028.py "$BASE" "$BUNDLE" "$PIN" zip1-slice RL "$RL_PIN" 3071 31
python3 -B bench_028.py "$BASE" "$BUNDLE" actual.json
OMEGA_BASE="$BASE" O28_FEA="$FEA" python3 -B test_provider_028.py
python3 -B check_exchange_028.py "$BASE" "$BUNDLE_A" "$BUNDLE_B" "$RECEIPT_A" "$RECEIPT_B"
```

Eight directed API/format tests are separate from the seven explicitly listed cross-edition refusal scenarios. Byte-identical FEA from A and B is deliberately refused when the binding token is foreign. Neither repeated scans nor the number of checked rows creates additional OEM acceptance tests. No SDK, ROM, offline images, search files or complete MP0/FEA are included here. The seven source files for the external CE lab were reproduced twice; no target build or native read was possible. BLOCKER 001 / NO_GO.

**Dated city scopes.** The separately pinned Dnipro and Kryvyi Rih runs (`city_read_028.py`, `DATED-CITY-PROVIDER-028.json`) open CT/CL/RT/RL/CTY via ZIP1 and RD directly. The two layouts of each city join every admitted S7 fragment through the physical S5 member to both typed S0 nodes, not a geometry-only placeholder. Dnipro: 937 RD / 18,128 S7; Kryvyi Rih: 967 RD / 14,825 S7. A/B are repeat presentations of the same references, not twice the available roads. Each host session distinguishes six complete LAB search files, three detached S0/S5/S7 components, and the S7 span index. Asking for a complete dated MP0 is refused. Rebuild using the resources lane's dated profile procedure, then run:

```sh
mkdir "$FRESH_PRIVATE_OUT"
python3 -B city_read_028.py "$BASE" "$CITY_SEARCH_ROOT" "$CITY_FIELDS_ROOT" "$FRESH_PRIVATE_OUT"
```

No UTF-8 alias is assumed to work as a native vehicle glyph. Source: © OpenStreetMap contributors, ODbL 1.0; the qualified 2026-12-19 country source SHA and actual regional geometry pins are recorded in receipts. No regional data files are published here.
