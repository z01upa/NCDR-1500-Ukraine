# NCDR-222 - OEM Root Window Provenance

Research snapshot, 14 December 2026. This directory preserves the scripts,
tests, traces, boundary evidence and SHA256SUMS from the submitted NCDR-222 ZIP.

## Key findings and limits

- Isolated SH4 fragments trace resource-relative bytes 102-105 through
  descriptor+0x18 to the search root's first 32-bit field (`xmax`).
- A widened RAM root bound alone does not select a Dnipro block: all 859
  inspected catalogue rectangles reject the Dnipro longitude at 0x03019C78.
- The Košice control selected block 1770 in isolated OEM search.
- These are HOST_PERTURBATION / static analyses, **not** authenticated
  Windows CE boot, registration of a new Ukrainian block, or OEM routing.
- The submitted report records 28 new checks and 49 prior regression tests.
  Independently in this workspace, `python -m unittest discover -s tests`
  ran 49 tests: 47 passed and 2 skipped; the 28 OEM checks require local
  original resources and were not rerun here.
- Original OEM MP0/firmware/DLL files are not included.

See `docs/NCDR222_FINAL_REPORT.md` and `evidence/ncdr222/` for the
reproduction procedure, limitations and machine-readable evidence.
