# Research-only BE PDX writer

Deterministically emits a ZIP1 wrapper and BE PDX type 26 payload with POI
catalogue, city and spatial indexes. Generating a test file does not prove that
a headset will register it or that it can navigate. The included source is
entirely synthetic, requires explicit opaque fields, and refuses ordinary
.PDX output names. The independent reader checks all rows against both indexes.

From the project root:

    export PYTHONPATH="$PWD:$PWD/evidence/omega-genesis/pdx_reader"
    python3 -B -m unittest discover -s evidence/omega-convergence/pdx -v
    python3 -B evidence/omega-convergence/pdx/pdx_be_writer.py \
      evidence/omega-convergence/pdx/BE_PDX_RESEARCH_INPUT.json /tmp/lab.NON_DRIVABLE.pdxlab
    python3 -B evidence/omega-genesis/pdx_reader/pdx_inspect.py /tmp/lab.NON_DRIVABLE.pdxlab

This does not infer missing access, restriction, resource identity or real
media fields. No real POI data or OEM code is included.
