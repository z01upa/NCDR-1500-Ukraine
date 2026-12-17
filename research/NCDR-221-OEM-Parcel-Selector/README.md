# NCDR-221 - OEM Parcel Selector (research snapshot)

Research snapshot from the 2026-12-14 NCDR-221 submission. Source scripts,
replay traces, checksums, and test results are retained under their original
relative paths.

## Evidence boundaries

- Košice: isolated SH4 parcel search selected EUZ physical block 1770.
- The independent validator resolved offset 28,613,989; payload SHA-256:
  `989a366dc1d53aeaeccfa50941ede1dcc0fe5368fb7dc83293867d8d0733d6dc`.
- Host zlib decompression is **not** an OEM decompression execution.
- Dnipro search rejection is established only for a controlled RAM search
  window; live WinCE registry/file-service bindings remain **UNVERIFIED**.
- The archive reports 49 regression tests and 15 NCDR-221 checks. They are
  archived outputs, not independent reruns by GitHub.
- No original MP0, firmware, DLL, WinCE RAM snapshot, or modified disc is
  included in this snapshot.

For prerequisites, exact commands, and limitations see `docs/NCDR221_FINAL_REPORT.md`.
