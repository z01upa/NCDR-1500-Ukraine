import struct
import unittest

from lk841_fnt_audit import audit


def fixture():
    buf=bytearray(147)
    for fmt, off, *values in [
        ("<HI",0,0x200,len(buf)), ("<H",74,11), ("<HH",86,0,12),
        ("<H",93,16), ("<I",105,144), ("<I",113,126),
        ("<HHHH",118,8,126,4,138),
    ]:
        struct.pack_into(fmt,buf,off,*values)
    # Single 12-byte glyph and synthetic terminal extent starts at 138.
    # Use height 6 for the terminal slot and two 6-byte columns for the glyph.
    struct.pack_into("<H",buf,74,5)
    struct.pack_into("<H",buf,88,6)
    struct.pack_into("<H",buf,118,10)
    buf[95:97]=bytes([65,65])
    buf[144:]=b"FX\0"
    return bytes(buf)


class FontMetadataTests(unittest.TestCase):
    def test_nominal(self):
        r=audit(fixture())
        self.assertEqual((r["pixel_height"],r["ascent"]),(6,5))
        self.assertEqual(r["ascii_width_max_px"],10)
        self.assertEqual(r["nonzero_width_slots"],1)
        self.assertFalse(r["native_CID_format_confirmed"])
        self.assertFalse(r["glyphs_exported"])

    def test_fails_closed(self):
        for pos in (0,2,88,96,105,113,118,120,122,124,-1):
            with self.subTest(pos=pos):
                buf=bytearray(fixture())
                buf[pos]^=(32 if pos in (118,122) else 1)
                with self.assertRaises(ValueError):
                    audit(bytes(buf))


if __name__=="__main__":
    unittest.main()
