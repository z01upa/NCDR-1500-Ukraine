# NCDR-220: Christmas Home - reproducible research snapshot (2026-12-14)

This directory preserves the **NCDR-220** source scripts, tests, coordinate/OEM research outputs, and publicly sourced OSM/OSRM reference geometry. Original Siemens firmware, original commercial map data, MP0 files, CD images and OEM executable binaries are **not** included.

Research gates: **OEM routing not executed; Ukraine region selection, disc acceptance, native WinCE boot and hardware route remain unverified**. `HOST_PERTURBATION` denotes isolated native-code calls under a host-provided runtime, never a physical-device acceptance result.

Files are preserved verbatim from the user-supplied `NCDR-220-Christmas-Home(1).zip`. See `SHA256SUMS` for per-file integrity and `NCDR220_CHRISTMAS_READINESS.uk.md` for the provenance and limitations. The archived result of 49 tests is a report, **not** independent CI verification. Run only tests that do not depend on absent OEM datasets.

**OpenStreetMap data:** © OpenStreetMap contributors, licensed under ODbL: https://www.openstreetmap.org/copyright. Route reference geometry originates from https://routing.openstreetmap.de/. Route geometries are historical research data, not advice about current road accessibility.

This directory is an archival research snapshot, not a drop-in replacement for `src/`, `tests/` or other authoritative code. Do not merge its experimental Writers into main until they pass separate review.
