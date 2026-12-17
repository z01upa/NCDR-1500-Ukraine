import copy
import unittest
from pathlib import Path
from unittest.mock import patch
from factory import compile_data, source_json, source_plan, verify_plan

class Verify(unittest.TestCase):
    def test_valid_and_bound_to_exact_plan(self):
        doc=source_json(Path(__file__).with_name("sample.geojson"))
        src=source_plan(doc)
        raw,counts=compile_data(doc)
        altered=copy.deepcopy(doc)
        altered['features'][0]['properties']['label']='substituted'
        wrong,_=compile_data(altered)
        grid=bytearray(raw)
        grid[111]^=1
        reserved=bytearray(raw)
        reserved[0]=1
        maxima = [bytearray(raw) for _ in range(4)]
        for changed, offset in zip(maxima, (92,95,96,99)):
            changed[offset] ^= 1
        with patch("factory.build",side_effect=AssertionError("must not rebuild")):
            self.assertEqual(verify_plan(raw,src),counts)
            for corrupted in (wrong,grid,reserved,*maxima,raw+b"\0"):
                with self.assertRaises(ValueError):
                    verify_plan(corrupted,src)
