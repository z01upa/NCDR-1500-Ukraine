import hashlib
from pathlib import Path
import tempfile
import unittest
from ncdr_mac.diff import byte_diff
from ncdr_mac.fixture_writer import encode, decode, modify

class Operations(unittest.TestCase):
    def test_binary_diff(self):
        with tempfile.TemporaryDirectory() as root:
            a,b=(Path(root)/s for s in ("a","b"))
            a.write_bytes(b"abcdef"); b.write_bytes(b"axcdeff")
            self.assertEqual(byte_diff(a,b)["ranges"],[{"offset":1,"length":1},{"offset":6,"length":1}])
            self.assertEqual(byte_diff(a,b,1)["changed_bytes"],2)
            self.assertFalse(byte_diff(a,b,1)["complete_range_list"])
            self.assertTrue(byte_diff(a,a)["equal"])
    def test_chunk_boundary(self):
        with tempfile.TemporaryDirectory() as root:
            a,b=(Path(root)/s for s in ("a","b"))
            a.write_bytes(b"a"*((1<<20)+5)); b.write_bytes(b"a"*((1<<20)-2)+b"bbbbbb"+b"a")
            self.assertEqual(byte_diff(a,b)["ranges"],[{"offset":(1<<20)-2,"length":6}])
    def test_fixture_plan_and_write(self):
        with tempfile.TemporaryDirectory() as root:
            a,b=(Path(root)/(s+".ncdrfixture") for s in ("a","b"))
            original=encode(b"before"); a.write_bytes(original)
            self.assertTrue(modify(a,b,"after")["dry_run"])
            self.assertFalse(b.exists())
            with self.assertRaises(ValueError): modify(a,b,"after",dry_run=False)
            with self.assertRaises(ValueError): modify(a,a,"overwrite")
            self.assertTrue(modify(a,b,"after",dry_run=False,expected_sha256=hashlib.sha256(original).hexdigest())["verified"])
            self.assertEqual(a.read_bytes(),original)
            self.assertEqual(decode(b.read_bytes()),b"after")
            with self.assertRaises(ValueError): modify(a,b,"overwrite")
    def test_fixture_integrity(self):
        with self.assertRaises(ValueError): decode(encode(b"before")+b"suffix")
        with self.assertRaises(ValueError): decode(encode(b"before")[:-2])
        with self.assertRaises(ValueError): decode(b"EUZ.MP0")
