from city import run
from osm_lab import run as osm_run
from pathlib import Path
import unittest


class CityFEA(unittest.TestCase):
    def test_pinned_source_and_independent_readback(self):
        source=(Path(__file__).resolve().parents[1]/'factory'/'smoke.osm').read_bytes()
        mp0,receipt=osm_run(None,source,budget=8000,lab_long_s4=True,lab_coincident_s0=True)
        raw,proof=run(source,mp0,receipt)
        self.assertEqual(proof['level_records'],[3,0,0,0])
        self.assertEqual(run(source,mp0,receipt,raw)[1],proof)
        for offset in (95,99,176,len(raw)-1):
            changed=bytearray(raw);changed[offset]^=1
            with self.subTest(offset=offset),self.assertRaises(ValueError):
                run(source,mp0,receipt,changed)
        with self.assertRaises(ValueError):
            run(source,mp0+b'\0',receipt,raw)
