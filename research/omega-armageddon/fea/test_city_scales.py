from hashlib import sha256
import json
from pathlib import Path
from unittest import TestCase
from city_scales import run
from osm_lab import run as osm_run


class MultiScale(TestCase):
    def test_explicit_rebuilt_in_every_level(self):
        src=(Path(__file__).resolve().parents[1]/'factory'/'smoke.osm').read_bytes()
        mp0,receipt=osm_run(None,src,budget=8000,lab_long_s4=True,lab_coincident_s0=True)
        p=dict(schema='fea-reviewed-lab-scales-v1',source_sha256=sha256(src).hexdigest(),
               mp0_sha256=sha256(mp0).hexdigest(),coarse_edge_rule='exclude-and-report-spill',
               classes=[['residential','service'],['residential'],['residential']])
        rawplan=json.dumps(p,sort_keys=True).encode()
        pin=sha256(rawplan).hexdigest()
        raw,proof=run(src,mp0,receipt,rawplan,pin)
        self.assertEqual(proof['level_records'],[3,3,2,2])
        self.assertEqual(run(src,mp0,receipt,rawplan,pin,raw)[1],proof)
        with self.assertRaises(ValueError):
            run(src,mp0,receipt,rawplan,'0'*64,raw)
        with self.assertRaises(ValueError):
            run(src,mp0,receipt,rawplan,pin,raw[:-1])
        p['classes'][2]=['motorway']
        different=json.dumps(p).encode()
        with self.assertRaisesRegex(ValueError,'nested'):
            run(src,mp0,receipt,different,sha256(different).hexdigest())
