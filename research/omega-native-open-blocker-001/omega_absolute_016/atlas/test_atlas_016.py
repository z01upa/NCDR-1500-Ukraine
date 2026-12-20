import struct
import unittest
import zlib

from fnt_bitmap_016 import Glyph,Strike,fnt_bitmap,glyph_points,paint
from atlas_display_016 import label_record,png,verify_appends


def made_font():
    # Standalone synthetic v2 strike. One 10px-wide, 2-row glyph followed
    # by one blank sentinel; glyph layout crosses an 8-bit stripe.
    b=bytearray(135)
    struct.pack_into("<HI",b,0,0x200,len(b))
    struct.pack_into("<H",b,74,1)
    struct.pack_into("<2H",b,86,0,2)
    struct.pack_into("<H",b,93,10)
    b[95:97]=b"AA"
    struct.pack_into("<3I",b,105,132,0,126)
    struct.pack_into("<4H",b,118,10,126,1,130)
    b[126:132]=b"\x80\x40\x40\x80\x00\x00"
    b[132:]=b"ZZ\0"
    return bytes(b)


class Fnt(unittest.TestCase):
    def test_byte_columns(self):
        d=fnt_bitmap(made_font())
        self.assertEqual(d,Strike(2,1,65,(Glyph(10,(513,258)),)))
        pts,advance=glyph_points(d,b"A",5,6)
        self.assertEqual(pts,{(5,5),(14,5),(6,6),(13,6)})
        self.assertEqual(advance,10)

    def test_missing_has_no_fallback(self):
        with self.assertRaisesRegex(ValueError,"no reviewed"):
            fnt_bitmap(made_font()).glyph(66)

    def test_reject_noncontiguous_table(self):
        bad=bytearray(made_font()); struct.pack_into("<H",bad,124,131)
        with self.assertRaisesRegex(ValueError,"non-contiguous"):
            fnt_bitmap(bytes(bad))

    def test_reject_bitmap_beyond_face(self):
        bad=bytearray(made_font()); struct.pack_into("<I",bad,105,131)
        with self.assertRaisesRegex(ValueError,"glyph table"):
            fnt_bitmap(bytes(bad))

    def test_reject_vector(self):
        bad=bytearray(made_font()); struct.pack_into("<H",bad,66,1)
        with self.assertRaisesRegex(ValueError,"header"):
            fnt_bitmap(bytes(bad))

    def test_reject_wrong_font_extent(self):
        with self.assertRaisesRegex(ValueError,"header"):
            fnt_bitmap(made_font()+b"\0")

    def test_composition_clips_without_touching_stride(self):
        initial=b"\x00"*24
        final,r=paint(fnt_bitmap(made_font()),b"A",(-1,1),initial,4,2,12,0xCAFE)
        self.assertEqual(r["mask_bits"],4)
        self.assertEqual(r["clipped_mask_bits"],3)
        self.assertEqual(r["affected_bounds"],[0,1,0,1])
        self.assertEqual(final[:12]+final[14:],b"\x00"*22)
        self.assertEqual(final[12:14],b"\xFE\xCA")

    def test_paint_additive_only(self):
        a=made_font(); initial=b"\0"*48
        out,r=paint(fnt_bitmap(a),b"A",(0,1),initial,12,2,24,65535)
        again,again_r=paint(fnt_bitmap(a),b"A",(0,1),out,12,2,24,65535)
        self.assertEqual(out,again)
        self.assertEqual(r["painted_delta_pixels"],4)
        self.assertEqual(again_r["painted_delta_pixels"],0)

    def test_png_byte_order(self):
        data=png(b"\x00\xf8\xe0\x07\x09\x09",2,1,6)
        end=33
        n,=struct.unpack_from(">I",data,end)
        self.assertEqual(data[end+4:end+8],b"IDAT")
        self.assertEqual(zlib.decompress(data[end+8:end+8+n]),b"\0\xff\0\0\0\xff\0")

    def test_exact_new_label_bytes(self):
        raw=label_record(b"LAB-7",((31,5),(24,-55)))
        self.assertEqual(struct.unpack_from(">BBHiiiB",raw),(195,7,1025,2,31,5,4))
        self.assertEqual(raw[17:-16],b"LAB-7\0")
        self.assertEqual(struct.unpack(">4i",raw[-16:]),(31,5,24,-55))

    def test_reject_unreviewed_label(self):
        with self.assertRaisesRegex(ValueError,"bounded new"):
            label_record(b"LAB-007",((31,5),(24,-55)))


if __name__=="__main__": unittest.main()
