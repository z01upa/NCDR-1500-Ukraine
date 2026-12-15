# PDX type 26: read-only research inspector

Run from the repository root:

    PYTHONPATH=. python3 -B -m unittest discover -s evidence/omega-genesis/pdx_reader -p test_pdx.py -v
    PYTHONPATH=. python3 -B evidence/omega-genesis/pdx_reader/pdx_inspect.py /path/to/local.EUZ.PDX

Reuses the canonical ZIP1 reader. It checks the observed big-endian logical
profile, catalogue, primary city and secondary spatial bucket extents and
bounds. Its output contains no original POI names, addresses or phone numbers.
This is not a writer, and the direct OEM catalogue reader is not proven to
consume these raw stock values. Runtime/native media acceptance is not claimed.
