import struct
import unittest
from map_open import MAGIC, OLD, as_reader, fea, native_scale_keys, scale_overlay


def build():
    data=bytearray(100+4*76)
    struct.pack_into(">III",data,88,4,1,1)
    for i,keys in enumerate(OLD):
        d=100+76*i
        struct.pack_into(">8i",data,d,0,0,10,10,10,10,1,1)
        struct.pack_into(">I",data,d+36,len(keys))
        struct.pack_into(f">{len(keys)}I",data,d+40,*keys)
        struct.pack_into(">I",data,d+72,len(data))
        start=len(data)+20
        data.extend(struct.pack(">IIHIIH",start,1,1,start+1,0,0)+b"X")
    return bytes(data)


class LabControls(unittest.TestCase):
    def test_only_active_words_changed_and_no_header_added(self):
        source=build()
        table=list(range(50,63))
        out=scale_overlay(source,table)
        observed=fea(as_reader(out),len(out))
        self.assertEqual([k for r in observed["levels"] for k in r["keys"]],table)
        self.assertEqual(source[:100],out[:100])
        self.assertEqual(source[404:],out[404:])
        self.assertFalse(observed["magic_match"])
        self.assertFalse(observed["major_match"])

    def test_unsafe_native_prefix_rejected(self):
        source=bytearray(build())
        source[:len(MAGIC)]=MAGIC
        with self.assertRaisesRegex(ValueError,"disabled"):
            scale_overlay(source,list(range(50,63)))

    def test_bad_maxima_and_duplicate_keys_rejected(self):
        source=bytearray(build())
        struct.pack_into(">I",source,96,0)
        with self.assertRaisesRegex(ValueError,"authored layout"):
            scale_overlay(source,list(range(50,63)))
        with self.assertRaisesRegex(ValueError,"namespace"):
            scale_overlay(build(),[50]*13)

    def test_unreviewed_rom_rejected(self):
        with self.assertRaisesRegex(ValueError,"wrong ROM"):
            native_scale_keys(b"fake")
