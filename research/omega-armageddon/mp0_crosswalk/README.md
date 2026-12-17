# Physical MP0 crosswalk (NO_GO)

Place this directory next to the candidate factory directory in
research/omega-armageddon. Run python3 -I -S -B mp0_crosswalk/test_crosswalk.py
or call mp0_crosswalk/mp0_crosswalk.py SOURCE MP0 LAB_REVISION.json.

The default output contains only aggregate counts and hashes. Optional
--local-ledger creates a private JSON file and refuses overwrite. Never publish
it: the file includes source road IDs and physical edge locations.

Record format: [way, zero_based_segment, original_from_node, original_to_node,
stored_order_matches_source, stored_S4_head_A, stored_S4_head_B, copies].
A head is [parcel_ordinal, physical_S4_slot]; each sorted copy is
[parcel_ordinal, S5_ordinal, [is_foreign,S0_or_S2_slot_A],
[is_foreign,S0_or_S2_slot_B]]. No straight byte offsets into compressed streams
are implied by these ordinals.

The validator recomputes deterministic source partition and head ordering;
checks official readback rather than locating roads by a geometric key; and
independently walks actual S5 records, resolving S2 only to a unique remote
head and requiring copies in both endpoint parcels. Matching the stored order
to OSM way order does not imply driving permission. The crosswalk cannot assign
or validate an S8 house number or IOF/IL intersection rule.
