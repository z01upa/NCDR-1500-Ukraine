import hashlib,json
from pathlib import Path
import tempfile
import unittest

from osm_metric_compile import NAME, STAMP, run, compile_osm, word
from osm_metric_readback import verify, independent
P=Path(__file__).resolve().parent
OSM=P/'Kharkiv-Kosmichna-MF002.osm'
BBOX=['36.2185','50.0142','36.2235','50.0220']
PIN='1ab329df5445cfc69f2a069f141d0f633c73028ab67eb89d7ffe9268961ad672'
class OSMMetric(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source=OSM.read_bytes()
        cls.blob,cls.receipt=compile_osm(cls.source,BBOX,budget=800)

    def test_exact_rebuild(self):
        self.assertEqual(hashlib.sha256(self.blob).hexdigest(),PIN)
        self.assertEqual((P/NAME).read_bytes(),self.blob)
        self.assertEqual(json.loads((P/STAMP).read_bytes()),json.loads(json.dumps(self.receipt)))

    def test_independent_decimal_and_reciprocals(self):
        r=verify(self.source,self.blob,self.receipt)
        self.assertEqual((r['physical_s5'],r['logical_edges'],r['reciprocal_pairs']), (252,234,18))
        self.assertEqual((r['min_word'],r['max_word'],r['parcels']), (4,608,13))

    def test_wrong_source_and_mixed_manifest(self):
        with self.assertRaisesRegex(ValueError,'binding'):
            verify(self.source+bytes(1),self.blob,self.receipt)
        other=json.loads(json.dumps(self.receipt))
        other['records'][0]['length_units']+=1
        with self.assertRaisesRegex(ValueError,'metric formula or placeholder'):
            verify(self.source,self.blob,other)
        other=json.loads(json.dumps(self.receipt))
        other['records'][0]['way_segment']+=1
        with self.assertRaisesRegex(ValueError,'source occurrence'):
            verify(self.source,self.blob,other)

    def test_corrupt_compressed_member(self):
        import struct
        x=bytearray(self.blob)
        offset,raw,packed=struct.unpack_from('<IHH',x,114+16)
        x[offset+packed-1]^=1
        b=bytes(x)
        other=dict(self.receipt,mp0_sha256=hashlib.sha256(b).hexdigest())
        import zlib
        with self.assertRaises((ValueError,zlib.error)):
            verify(self.source,b,other)

    def test_fresh_dir_and_verify_without_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            a=Path(d)/'a';b=Path(d)/'b'
            run(OSM,a,bbox=BBOX,budget=800);run(OSM,b,bbox=BBOX,budget=800)
            self.assertEqual((a/NAME).read_bytes(),(b/NAME).read_bytes())
            self.assertEqual((a/STAMP).read_bytes(),(b/STAMP).read_bytes())
            run(OSM,a,bbox=BBOX,budget=800,verify=True)
            with self.assertRaises(FileExistsError): run(OSM,a,bbox=BBOX,budget=800)
            (a/NAME).write_bytes(b'wrong')
            with self.assertRaisesRegex(ValueError,'bytes or receipt'):run(OSM,a,bbox=BBOX,budget=800,verify=True)

    def test_no_minimum_clamp_and_no_unproved_zero(self):
        # Same ten-microdegree resolution; east-only 1 tick at 50° and at 30°.
        a=(3600000,5000000);b=(3600001,5000000)
        c=(3600000,3000000);d=(3600001,3000000)
        self.assertEqual((word(a,b),word(c,d)),(2,3))
        self.assertEqual((independent(a,b),independent(c,d)),(2,3))
        with self.assertRaisesRegex(ValueError,'metric domain'): word(a,a)
        with self.assertRaisesRegex(ValueError,'metric domain'): word((1,-1),(2,-1))

    def test_reversible_metric_and_frozen_control(self):
        for r in self.receipt['records']:
            a,b=r['xy'];self.assertEqual(word(a,b),word(b,a))
        # Public readback contains both copies of an actual Kosmichna source occurrence.
        q=[a for a in self.receipt['records'] if a['way']==282455029 and a['way_segment']==0]
        self.assertEqual({(r['parcel'],r['s5'],r['length_units']) for r in q},{(3,6,16),(8,5,16)})

if __name__=='__main__':unittest.main()
