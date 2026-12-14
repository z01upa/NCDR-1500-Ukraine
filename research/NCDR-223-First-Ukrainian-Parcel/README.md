# NCDR-223: First Ukrainian Parcel (research snapshot)

Submitted on 2026-12-14. This snapshot preserves the original research scripts,
test files, SH4 register/instruction traces, and machine-readable evidence
under their original relative paths.

## Confirmed scope of the submitted research

- In an isolated **HOST_PERTURBATION** replay, unchanged OEM SH4 code at
  `0x03019C18` emitted the physical catalogue index for a new Dnipro
  geographical rectangle.
- The minimal-move variant emitted index **1739** and preserved the Košice
  control at **1770**; source indices 1739 and 2832 were relocated.
- This does **not** prove Windows CE resource registration, live file access,
  writing a valid Dnipro MP0 payload, routing, or acceptance by hardware.
- No Dnipro map file/ISO was produced. There is no original OEM MP0, firmware,
  DLL, RAM snapshot, or complete original OSM source included here.
- The 49-test unit suite ran independently in a clean temporary folder:
  **47 passed, 2 skipped** because original OEM MP0 fixtures were absent.
  The OEM-specific replay results in the evidence directory were not
  independently rerun in this environment.

See `docs/NCDR223_FINAL_REPORT.md` for the procedures and prerequisites.
The submitted `SHA256SUMS` applies only to its original 65 files, not this README.
