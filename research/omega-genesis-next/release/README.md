# 947b transaction QA

Use the Final Execution factory entry point and the exact six-file detached 947b input (three payloads and three receipts). From this directory:

```sh
PYTHON=python3.12 python3.12 qa_matrix.py /path/to/factory.sh /path/to/Cold.SINGLE_REVISION_LAB_ONLY > repeat.json
cmp ACCEPTANCE.json repeat.json
```

This is an independent consumer of the CLI, not another producer. The original matrix is pinned to GENESIS evidence; its partial writer/reader flags do not mean full coverage. Every present candidate digest and size is rechecked; the matrix tests resource presence, not runtime acceptance. Negative tests modify only disposable staged copies. Release code 3 is expected for an intact but incomplete 947b set; 2 for an invalid one. A zero QA script exit status means the refusal worked, not permission to burn a disc. Two byte-identical copies are not independent source recompilations. No device or original image is touched.
