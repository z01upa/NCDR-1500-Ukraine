# Secondary PDX writer, structural / NO_GO

Add the directories containing the prior pdx_inspect.py (omega-genesis/pdx) and pdx_buckets.py (omega-final-execution/visual) to PYTHONPATH. Run:

    python3 -B -m unittest test_pdx_spatial_writer
    python3 -B pdx_spatial_writer.py BNLZ.PDX CEZ.PDX SCZ.PDX

The writer takes bounds, and for each category (dx, dy, declared ny, rows, selected ordinals in intended order). It derives keys from coordinates, groups stably, orders keys, computes counts and global offsets, and encodes rows using the existing primary serializer. Use declared ny as stride: deriving spanY // dy + 1 instead changed six BNLZ directory entries in a negative control. Mirroring the primary wholesale is also incorrect: BNLZ primary payload 11,619,684 bytes versus secondary 8,402,461.

The comparison is a lossless logical round trip, not prediction. It uses original category boundaries to recover selection/order and supplements unmatched or excess records from the secondary stream, with multiplicity. No original bucket keys or per-bucket counts feed the writer. Supplied selector order is preserved inside each bucket. This does not derive the policy for selecting POIs from OSM, nor establish hardware compatibility, navigation, voice or CID. SPATIAL.json order is BNLZ, CEZ, SCZ. No original files exported.
