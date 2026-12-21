"""Targeted edition/authorship/byte-range tests; actual O25 source is required, not synthetic."""
import json,os,shutil,struct,tempfile,unittest
from pathlib import Path
import native_fields_026 as f
class Fields(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.environ.get("OMEGA026_GEOMETRY_SQLITE"): raise RuntimeError("set OMEGA026_GEOMETRY_SQLITE to exact O25 Kharkiv geometry")
        cls.db=Path(os.environ["OMEGA026_GEOMETRY_SQLITE"])
        cls.work=tempfile.TemporaryDirectory();cls.good=Path(cls.work.name)/"good.NON_DRIVABLE";cls.out=f.build(cls.db,cls.good,89503763)
    @classmethod
    def tearDownClass(cls):cls.work.cleanup()
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.copy=Path(self.tmp.name)/"copy.NON_DRIVABLE";shutil.copytree(self.good,self.copy)
    def rebind_artifacts(self):
        m=json.loads((self.copy/"BUILD.json").read_bytes());m["artifacts"]={k:{"bytes":(self.copy/k).stat().st_size,"sha256":f.hashfile(self.copy/k)} for k in f.NAMES};(self.copy/"BUILD.json").write_bytes(f.dump(m))
    def test_anchor_and_ranges(self):
        self.assertEqual((19,18,8,11),(self.out["points"],self.out["edge_fields"],self.out["closed_s4"],self.out["withheld_s4"]))
        self.assertFalse(self.out["mp0"]);self.assertEqual(144,(self.copy/"S5.fields").stat().st_size)
        self.assertEqual(self.out,f.verify(self.db,self.copy))
    def test_even_ties_and_calibration_domain(self):
        self.assertEqual([0,2,-2,0],[f.e5(x) for x in (50,150,-150,-50)])
        with self.assertRaises(ValueError):f.length((0,12345),(500000,12345))
    def test_incorrect_length_with_rehashed_manifest(self):
        p=self.copy/"S5.fields";b=bytearray(p.read_bytes());b[4]^=1;p.write_bytes(b);self.rebind_artifacts()
        with self.assertRaisesRegex(ValueError,"metric"):f.read_fields(self.copy)
    def test_reversed_source_orientation_with_same_metric(self):
        p=self.copy/"S5.fields";b=bytearray(p.read_bytes());b[:4]=b[2:4]+b[:2];p.write_bytes(b);self.rebind_artifacts()
        with self.assertRaisesRegex(ValueError,"source slot"):f.read_fields(self.copy)
    def test_s4_side_flipped(self):
        p=self.copy/"S4.fields";b=bytearray(p.read_bytes());b[2]^=16;p.write_bytes(b);self.rebind_artifacts()
        with self.assertRaisesRegex(ValueError,"arms"):f.read_fields(self.copy)
    def test_structurally_readable_but_orphaned_source_edition(self):
        m=json.loads((self.copy/"BUILD.json").read_bytes());m["source_sha256"]="f"*64;(self.copy/"BUILD.json").write_bytes(f.dump(m))
        self.assertEqual(18,len(f.read_fields(self.copy)["edges"]))
        with self.assertRaisesRegex(ValueError,"source does not reproduce"):f.verify(self.db,self.copy)
    def test_no_overwrite_no_device_extension_no_empty_way(self):
        with self.assertRaises(ValueError):f.build(self.db,self.copy)
        with self.assertRaises(ValueError):f.build(self.db,Path(self.tmp.name)/"Region.MP0")
        nope=Path(self.tmp.name)/"nope.NON_DRIVABLE"
        with self.assertRaises(ValueError):f.build(self.db,nope,-1)
        self.assertFalse(nope.exists())
    def test_truncated_and_extra_file_rejected(self):
        p=self.copy/"S0.runs";p.write_bytes(p.read_bytes()[:-1]);self.rebind_artifacts()
        with self.assertRaises(ValueError):f.read_fields(self.copy)
        (self.copy/"S7.forced").write_bytes(b"")
        with self.assertRaisesRegex(ValueError,"inventory"):f.read_fields(self.copy)
