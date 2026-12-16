import unittest
from struct import pack_into
from level_frame import emit_level,validate
from cell_storage import Cell
from fea_records import Feature,encode

def fixture():
    d=bytearray(404)
    for level in range(4):
        x=100+76*level
        pack_into('>19i',d,x,0,0,8,8,8,8,1,1,0,1,level+1,0,0,0,0,0,0,0,len(d))
        a=Cell(b'',0) if level==0 else Cell(encode(Feature(195,7,0,(0,0),0,b'P',((1,1),(1,1)))),1)
        d+=emit_level([a],len(d),level,(0,0,8,8,1,1))
    return d
class Frame(unittest.TestCase):
    def test_four_frames(self):
        self.assertEqual(validate(fixture()),[1,2,3,4])
    def test_outer_mutations(self):
        for at in (423,407,175,219,127):
            p=fixture()
            p[at]^=3
            with self.subTest(at=at),self.assertRaises(ValueError):validate(p)
