# FEA stock overhang controls

Independent report compares owning-cell rectangles to all actual crossings of neighboring interiors with exact rational clipping used only as an intersection predicate. Type/subtype/label and exact geometry comparisons do not establish underlying object identity. No source bytes, labels, locations or screenshots are exported.

For readback use `PYTHONPATH=/path/to/fea_records/files python3 -B overhang_neighbors.py /private/EUZ.FEA`.

To replay SH4 controls, add the project checkout (containing `tools/s4_field_291.py`) and the independent `fea_records.py` directory to PYTHONPATH; run Python 3.11 with pypcode installed: `python3 -B native_overhang.py /private/NavigationRem.text /private/EUZ.FEA`. Both private input hashes are pinned. The decoder receives exact read-only original logical row bytes; the host selects the row and mask bit and emulates allocator/memcpy only. The test checks exact decoded points and the native geometry bounds. This does not run stock cell selection, media registration, the renderer or CID. It cannot determine whether the renderer draws an overhang with the owner out of view, nor does it justify a general clipping, rounding, or padding rule.
