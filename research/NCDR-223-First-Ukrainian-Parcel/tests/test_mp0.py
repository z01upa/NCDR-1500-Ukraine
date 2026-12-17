import hashlib
import os
import struct
import tempfile
import unittest
import zlib
from pathlib import Path
from ncdr_mac import mp0, verifier


RAW = struct.pack("<HH",46,0)*11 + b"xx"


def fixture(first=zlib.compress(RAW)):
    h = bytearray(114)
    h[:13] = b"(*$SIEMENS&^)"
    struct.pack_into("<I",h,86,2)
    struct.pack_into("<H",h,112,2)
    pos = 170
    for stream, expected in [(first,len(RAW)), (zlib.compress(b"ok"),2)]:
        h += struct.pack("<4iIHH",0,1,2,3,pos,expected,len(stream))
        pos += len(stream)
    return h + bytes(8) + first + zlib.compress(b"ok")


class TestMP0(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.p = Path(root.name)/"fixture.MP0"
        self.p.write_bytes(fixture())

    def test_physical_order(self):
        data = fixture()
        data[114:138], data[138:162] = data[138:162], data[114:138]
        self.p.write_bytes(data)
        self.assertEqual(mp0.inspect(self.p)["mode"],"DISCOVERY_READ_ONLY")
        self.assertEqual(mp0.raw_block(self.p,0),b"ok")
        self.assertEqual(len(mp0.block(self.p,1)["sections"]),11)
        v = verifier.verify(self.p,1)
        self.assertTrue(v["ok"])
        self.assertEqual(v["raw_sha256"],hashlib.sha256(RAW).hexdigest())
        self.assertEqual(self.p.read_bytes(),data)

    def test_unknown(self):
        for bad in (bytes(115),fixture()[:165],fixture()[:112]+bytes(2)+fixture()[114:]):
            self.p.write_bytes(bad)
            self.assertEqual(mp0.inspect(self.p)["mode"],"UNKNOWN_FORMAT")
            with self.assertRaises(ValueError):
                verifier.verify(self.p)

    def test_bad_id(self):
        for i in (-1,2,False,0.5,"0"):
            for f in (mp0.block,verifier.verify):
                with self.assertRaises(ValueError):
                    f(self.p,i)

    def test_bad_extent(self):
        data = fixture()
        data[130:134] = bytes(4)
        for bad in (data,fixture()[:-1],fixture()+b"x"):
            self.p.write_bytes(bad)
            self.assertTrue(mp0.inspect(self.p)["index_errors"])
            self.assertFalse(verifier.verify(self.p)["ok"])

    def test_bad_stream_isolated(self):
        src = zlib.compress(RAW)
        h = mp0.inspect(self.p)["sha256"]
        for stream in (src[:-1],src+b"!",zlib.compress(b"a"*1000000),zlib.compress(b"a")):
            self.p.write_bytes(fixture(stream))
            self.assertNotEqual(mp0.inspect(self.p)["sha256"],h)
            self.assertTrue(mp0.blocks(self.p)[0]["error"])
            with self.assertRaises(ValueError):
                mp0.raw_block(self.p,0)
            self.assertEqual(mp0.raw_block(self.p,1),b"ok")
            v = verifier.verify(self.p)
            self.assertEqual(v["checked"],1)
            self.assertFalse(v["ok"])

    @unittest.skipUnless(os.getenv("NCDR_REAL_MP0"),"set NCDR_REAL_MP0 for OEM read-only test")
    def test_original(self):
        p = Path(os.environ["NCDR_REAL_MP0"])
        d = mp0.inspect(p)
        self.assertEqual(d["mode"],"STRICT_KNOWN_PROFILE")
        rows = mp0.blocks(p)
        self.assertFalse(any(row["error"] for row in rows))
        v = verifier.verify(p)
        self.assertTrue(v["ok"])
        self.assertEqual(v["checked"],len(rows))
        self.assertEqual(d["sha256"],v["sha256"])
        self.assertEqual(d["sha256"],v["sha256_after"])
        self.assertEqual(rows[2738]["raw_sha256"],verifier.verify(p,2738)["raw_sha256"])

