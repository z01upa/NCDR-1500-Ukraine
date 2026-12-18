import struct
import unittest
import zlib

from atlas_visibility import relabel
from cell_open import unpack_cell


def road(mask):
    return struct.pack(">BBHiiiB",20,0,0,2,11,15,mask)+b"\0"+struct.pack(">iihh",11,15,1,1)


class Controls(unittest.TestCase):
    def test_geometry_survives_change(self):
        src=road(1)*2
        out=relabel(src,2,1,15)
        self.assertEqual([i for i in range(len(src)) if src[i]!=out[i]],
                         [16,len(road(1))+16])
        self.assertEqual(relabel(out,2,15,1),src)

    def test_foreign_type_mask_label_and_count_refused(self):
        for row,count in ((b"\xc3"+road(1)[1:],1),(road(3),1),
                          (road(1)[:17]+b"A"+road(1)[18:],1),(road(1),2)):
            with self.subTest(row=row,count=count),self.assertRaises(ValueError):
                relabel(row,count,1,15)

    def test_zlib_trailing_byte_and_advertised_size_refused(self):
        raw=b"r"*1024
        compressed=zlib.compress(raw,9)
        self.assertEqual(unpack_cell(compressed,len(raw)),raw)
        for packed,n in ((compressed+b"\0",len(raw)),(compressed,len(raw)-1),
                         (compressed,len(raw)+1)):
            with self.assertRaises(ValueError):
                unpack_cell(packed,n)

    def test_equal_length_ignores_zlib_prefix(self):
        raw=b"\x78\xda_not_an_encoded_stream"
        self.assertEqual(unpack_cell(raw,len(raw)),raw)


if __name__=="__main__":
    unittest.main()
