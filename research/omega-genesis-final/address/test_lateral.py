"""Synthetic strict-reader tests, no original assets."""
import struct
from pathlib import Path
import unittest
from unittest.mock import patch
from tempfile import TemporaryDirectory
from lateral import points

class Test(unittest.TestCase):
    def graph(self, declared_s8=1, edge=0):
        d=bytearray(71)
        struct.pack_into('<HH',d,20,46,1)
        struct.pack_into('<HHH',d,32,60,declared_s8,71)
        struct.pack_into('<I',d,56,42)
        struct.pack_into('<HBII',d,60,edge,0,5,7)
        return d
    def verify(self,d):
        with TemporaryDirectory() as td:
            p=Path(td)/'synthetic'
            p.touch()
            with patch('lateral.parts',return_value=(None,[(0,0,0,0,0,len(d))],None,[b'placeholder'])), patch('lateral.inflate',return_value=d):
                return list(points(p))
    def test_read(self):
        self.assertEqual([{0:[(5,7,42)]}],self.verify(self.graph()))
    def test_wrong_extent(self):
        with self.assertRaisesRegex(ValueError,'extents'):
            self.verify(self.graph(declared_s8=2))
    def test_edge_oob(self):
        with self.assertRaisesRegex(ValueError,'edge absent'):
            self.verify(self.graph(edge=1))
if __name__=='__main__':unittest.main()
