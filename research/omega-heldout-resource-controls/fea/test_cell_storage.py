from cell_storage import Cell,emit_cells
from struct import unpack_from
import unittest
import zlib
class Storage(unittest.TestCase):
    def test_directory_roundtrip_and_repeatability(self):
        fixture=(Cell(b'',0),Cell(b'abcdefgh',1),Cell(b'Z'*1024,2),Cell(b'',0))
        origin=1000
        directory,payload=emit_cells(fixture,origin)
        self.assertEqual((directory,payload),emit_cells(fixture,origin))
        self.assertEqual(len(directory),10*4+4)
        for i,c in enumerate(fixture):
            a,n,count=unpack_from('>IIH',directory,i*10)
            b=unpack_from('>I',directory,(i+1)*10)[0]
            stored=payload[a-origin:b-origin]
            self.assertEqual(len(c.plain),n)
            self.assertEqual(c.record_count,count)
            self.assertEqual(zlib.decompress(stored) if b-a<n else stored,c.plain)
            if i==2:self.assertLess(b-a,n)
        self.assertEqual(unpack_from('>I',directory,40)[0],origin+len(payload))
    def test_equal_size_remains_raw(self):
        a=next(b'A'*n for n in range(1,128) if len(zlib.compress(b'A'*n,9))==n)
        self.assertNotEqual(a,zlib.compress(a,9))
        self.assertEqual(emit_cells([Cell(a,1)],7)[1],a)
    def test_storage_rejects_invalid_shape_and_overflow(self):
        for cell,start in [(Cell(b'x',0),0),(Cell(b'',1),0),(Cell(b'x',65536),0),
                           (Cell(b'x',1),0xffffffff),(Cell(b'x',1),-1)]:
            with self.subTest(cell=cell,start=start),self.assertRaises(ValueError):
                emit_cells([cell],start)
