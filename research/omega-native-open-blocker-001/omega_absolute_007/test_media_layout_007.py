import io
import struct
import tempfile
import unittest
from pathlib import Path

from media_layout_007 import SECTOR, duplex, record, scan, scan_image


def rec(name, lba, size, flags):
    raw=bytearray(max(34,33+len(name)+int(len(name)%2==0)))
    raw[0]=len(raw); raw[25]=flags; raw[32]=len(name);raw[33:33+len(name)]=name
    struct.pack_into("<I",raw,2,lba);struct.pack_into(">I",raw,6,lba)
    struct.pack_into("<I",raw,10,size);struct.pack_into(">I",raw,14,size)
    raw[28:32]=b"\1\0\0\1"
    return raw


class MediaReadbackTests(unittest.TestCase):
    def test_two_namespaces_same_extent(self):
        entries = []
        for codec,name in (("ascii","MP0.BIN;1"),("utf-16-be","Mp0.bin")):
            root = rec(b"\0",0,SECTOR,2)
            desc = bytes(156)+root
            row=rec(name.encode(codec),1,68,0)
            files,dirs=scan(io.BytesIO((root+row).ljust(SECTOR,b"\0")),desc,2,codec)
            entries.append(next(iter(files.values())))
            self.assertEqual(dirs,{"":(0,SECTOR)})
        self.assertEqual(entries,[(1,68),(1,68)])

    def test_extent_and_mirror_refuse_inconsistent_media(self):
        good=rec(b"ABC",1,10,0)
        self.assertEqual(record(good,2,"ascii"),("ABC",1,10,False))
        altered=good[:]; altered[9]=2
        with self.assertRaisesRegex(ValueError,"endian"):
            duplex(altered,2)
        with self.assertRaisesRegex(ValueError,"outside"):
            record(good,1,"ascii")
        altered=good[:]; altered[25]|=0x80
        with self.assertRaisesRegex(ValueError,"special"):
            record(altered,2,"ascii")

    def test_pinned_image_identity_precedes_parse(self):
        with tempfile.TemporaryDirectory() as d:
            f=Path(d)/"wrong.iso";f.write_bytes(b"not the input")
            with self.assertRaisesRegex(ValueError,"pinned"):
                scan_image(f,"0"*64)
