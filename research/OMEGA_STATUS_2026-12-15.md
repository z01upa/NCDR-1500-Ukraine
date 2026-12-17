# OMEGA research status, 2026-12-15

Laboratory research only; no physical NCDR 1500 acceptance and no map suitable for driving.

## Recorded milestones (agent reports and inspected archive evidence)

| Stage | Result | Local commit where reported |
|---|---|---|
| 224 | OEM readback of 174 Ukrainian S0 coordinates; structural encoding only | d6fa2ad |
| 225 | OEM weight lookup differential, endpoint domains and mask predicate | 742190c (starting HEAD) |
| 227 OMEGA | 209-byte detached lab container, OEM selector and extent, host file read/zlib | local only |
| 228 | OEM-generated predecessor chain, host termination | f49fd6c / 0ecc642 |
| 230 | OEM controller 0x03098AE8 computes local route and reconstructs result; alternate weight choice; disconnected return code 2 | 734e36e / 4d56699 |
| 231 | OEM parcel 1739 load/cache and external endpoints in 400-byte linked fixture | c4349cf |
| 232 | Full OEM interparcel routing after regional descriptor initialization; 174-node maps with 3, 5, 10, 30 parcels | 2477d09 |
| 233 | FILE_EXACT routing from serialized experimental S5 fields, no ingress S5 RAM substitutions; 30-parcel fixture 4981 bytes | df694fe |

NCDR-233: 15/15 ingress payload hash matches in the reported 30-parcel run; 14 nodes and 9 cross-parcel transitions. File-stored turn mask changes the route; moving mask 0x02 to 0x08 after S4 slot permutation restores the detour. Bits 8/9 select physical endpoint candidates in the tested ABI, not a proven one-way encoder. All 268 arcs remain UNKNOWN_ACCESS in the source gate. The manoeuvre distance conversion is demonstrated, but the unit of S5+10 is not established.

NCDR-233 agent suite: 134 checks, no failures or skips. Independent local subset: 132 passes / 134, two skipped for missing original resources; ten saved traces checked against binary maps, not fresh OEM execution. NCDR-232 archive integrity: 199/199 hashes; NCDR-233: 239/239 hashes.

## Archive and integration status

The current research branch is an archival branch; it is not a merge of the local agents' commits. The full local consolidated archive was generated from available NCDR-224, 225, 227, 232, 233 packages: 289 selected files, SHA-256 98ba3218b5457f4eda490ced6d93778a35c8ecb9d8e5938c4603c18bf5ee0072. The original OEM ROMs/maps, raw trace archives, and incremental Git bundles were excluded. The source archive is not claimed to be uploaded unless a corresponding repository file is present.

Next: real one-way semantics on an interior edge, access/road class evidence, S5+10 physical units, verified semantic FILE_EXACT maps, destination selection, navigation resources and stationary hardware acceptance. Never use laboratory fixtures for driving. No firmware modifications.

## ODYSSEY checkpoint (2026-12-15)

**Release: NO_GO.** Local laboratory HEAD: `bfac3a45523360e4c48988b641a5abee66fda368`. Archive: NCDR-OMEGA-KHARKIV-ODYSSEY-Lab(1).zip, SHA-256 `70346d51bdf78e426700f3a01a2c4d56ed87ad1668e0286c999697d09b96620c`. All 535 listed archive hashes matched on inspection. The archived report records 157/157 regression checks; these were not independently rerun during this publication.

- Native host-adapted routing: a coordinate-derived edge-key handoff produced a 26-segment route across four blocks; the reverse was rejected on that directional fixture. A second controlled graph returned 27 transitions. Exact start position is lost and replaced with the edge midpoint. Neither full native address routing nor universal access/turn semantics is established.
- One isolated OSM turn restriction differential is recorded; it does not establish arbitrary turn encodings.
- On the separate Bound3 edition, native guidance produced three 0x1C6 messages and the reverse run's C1 was accepted by Data Manager (58 bytes). Queue delivery was adapted. No CID/voice acceptance.
- Expanded structural build: 1,221 segments, 16 names, 22 blocks. Experimental IOF/IL self-singletons differ from the three-stock-edition census (1,988,039 IL entries, no singletons or self-links).
- Database provider registration, genuine DBVersion, precise DB CoLocation, native address-to-route chain, full FEA, transport semantics and optical/hardware acceptance remain open. No CD image exists.
- Read-only optical directory/path-index validators and detached test source/log are preserved in research/omega-kharkiv-odyssey/media/. These checks are diagnostic, not proof of NCDR compatibility.

Next: one revision, genuine registration and DBVersion, exact destination without edge-only adapter, transport-audited native route, guidance/display/voice, then lawful reference-media comparison and separately authorized stationary acceptance. No OEM originals, raw RAM traces, geospatial fixtures, or disc images included in this publication. Main and active Writer unchanged.
