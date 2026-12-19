"""Independent synthetic controls for numerical and read-only ISO contracts."""
from types import SimpleNamespace
import struct
import unittest

from atlas_pipeline_010 import PEN_UP, SCREEN_BREAK, count_changes, split_vertices, view_config
from optical_extent_010 import SECTOR, entries, extent, lookup, root_sectors


def pair(n,width):
    return n.to_bytes(width,"little")+n.to_bytes(width,"big")


def rec(label, lba, size, kind=0):
    n=33+len(label)+(1-len(label)%2)
    row=bytearray(n)
    row[0]=n
    row[2:10]=pair(lba,4)
    row[10:18]=pair(size,4)
    row[25]=kind
    row[28:32]=pair(1,2)
    row[32]=len(label)
    row[33:33+len(label)]=label
    return bytes(row)


def directory(*items):
    return b"".join(items).ljust(SECTOR,b"\0")


def pvd(root,capacity):
    buf=bytearray(SECTOR)
    buf[:7]=b"\x01CD001\x01"
    buf[80:88]=pair(capacity,4)
    buf[128:132]=pair(SECTOR,2)
    buf[156:156+len(root)]=root
    return buf


class TestReadOnlyISO(unittest.TestCase):
    def test_true_length_and_directory_order(self):
        blocks={16:pvd(rec(b"\0",23,2048,2),100),
                23:directory(rec(b"DB",28,2048,2),rec(b"\0",23,2048,2)),
                28:directory(rec(b"BNLZ.MP0;1",54,2421),rec(b"ZONE.CFG;1",76,62),
                             rec(b"BNLZ.FEA;1",52,2017))}
        actual=[]
        def read(lba,count,how):
            self.assertEqual(count,1)
            actual.append((lba,how))
            return blocks[lba]
        f,g,z=lookup(read,100)
        self.assertEqual((f.lba,f.size,g.lba,g.size,z.lba,z.size),(52,2017,54,2421,76,62))
        self.assertEqual(actual,[(16,"PVD"),(23,"root-directory"),(28,"DB-directory")])

    def test_big_little_value_mismatch_is_refused(self):
        b=bytearray(rec(b"BNLZ.FEA;1",20,42))
        b[9] ^= 1
        with self.assertRaisesRegex(ValueError,"mirrors disagree"):
            extent(b,100)

    def test_linked_entry_extent_and_alias_rejected(self):
        with self.assertRaisesRegex(ValueError,"outside medium"):
            extent(rec(b"BNLZ.FEA;1",99,2049),100)
        with self.assertRaisesRegex(ValueError,"single-extent"):
            extent(rec(b"BNLZ.FEA;1",99,2048,0x80),100)

    def test_ambiguous_versions_rejected(self):
        with self.assertRaisesRegex(ValueError,"ambiguous"):
            entries(directory(rec(b"BNLZ.FEA;2",30,423),rec(b"BNLZ.FEA;1",20,42)),100)

    def test_padding_consistency(self):
        raw=directory(rec(b"BNLZ.FEA;1",20,42))
        with self.assertRaisesRegex(ValueError,"directory padding"):
            entries(raw[:-1]+b"\x01",100)

    def test_capacity_or_root_kind_not_inferred(self):
        with self.assertRaisesRegex(ValueError,"descriptor"):
            root_sectors(pvd(rec(b"\0",24,2048,2),100),101)
        with self.assertRaisesRegex(ValueError,"root directory"):
            root_sectors(pvd(rec(b"\0",24,2048,0),100),100)


class TestNumericProjection(unittest.TestCase):
    def test_no_merged_contours_on_repeated_markers(self):
        a,b,c,d=(10,20),(40,20),(70,40),(100,40)
        seq=(SCREEN_BREAK,a,b,SCREEN_BREAK,SCREEN_BREAK,c,d,SCREEN_BREAK)
        self.assertEqual(split_vertices(seq,SCREEN_BREAK),((1,(a,b)),(5,(c,d))))
        self.assertNotEqual(split_vertices(seq,SCREEN_BREAK),((1,(a,b,c,d)),))

    def test_signed_coordinates_and_pan_zoom(self):
        pts=((17,39),(177,159))
        fixture=SimpleNamespace(W=128,H=96)
        stack=SimpleNamespace(V=0x14,D=0x54,WND=0x94,ROT=0xb4)
        s1,base=view_config(fixture,stack,pts,0,1,(0,0))
        s2,alt=view_config(fixture,stack,pts,1,2,(5,-5))
        self.assertEqual(tuple(map(base,pts)),((32,66),(96,30)))
        self.assertEqual(tuple(map(alt,pts)),((97,116),(25,-12)))
        self.assertEqual(base(PEN_UP),SCREEN_BREAK)
        actual={}
        s1(SimpleNamespace(put=lambda a,b:actual.setdefault(a,b)))
        self.assertEqual(struct.unpack("<4i",actual[stack.D]),(320,320,97,99))

    def test_full_pixel_comparison_rejects_short_stride(self):
        self.assertEqual(count_changes(b"\xff\x00\x05\x10",b"\xff\x00\x05\x30"),1)
        with self.assertRaisesRegex(ValueError,"RGB565"):
            count_changes(b"\0\0",b"\0")
