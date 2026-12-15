# OMEGA KHARKIV: real-source laboratory geometry and street catalog

This is interoperability research for civilian automotive navigation. It is not a map release and was not tested on a physical head unit.

- On a versioned OpenStreetMap extract retrieved 2026-12-15 at 17:57:04 UTC, a local structural prototype compiled 1,148 segments (1,097 nodes, 22 parcels, 58 reciprocal links). Independent readback and reordered XML produced the same binary.
- One nine-file laboratory set binds 117 named road segments to 134 physical S8 records. In separate host-adapted passes over the same resource bytes, unchanged OEM code read the four address-search resources, then RD and CTY; the caller relayed the native road ID. S8/IOF/IL relationships were verified by host readback only.
- No native DBVersion, automatic address-to-route, guidance, live roadway-access verification, usable optical media, or driver-facing release. Original firmware was not altered.
- `stock_volume_join.py` and its aggregate study are a metadata control, not a way to compute an active DBVersion.
- The separate self-contained lab archive contains compiler source, attribution, pinned inputs, negative tests, and exact commands. This public note includes neither selected customer control positions nor archive binaries.
