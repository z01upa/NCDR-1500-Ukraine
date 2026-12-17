import struct
import unittest

from tools.ncdr217_s0 import (audit_reference_coverage, coord_reader, coordinates_payload,
    independent_binary, indexes, link_validate, permit_write, read_index, remap_validate, sort_validate)
from tools.ncdr217_watch import NODE, intersects, valid_access
from tools.s4_field_291 import decode, independent_candidates


class Validators(unittest.TestCase):
    def test_half_open_watch_8_16_32(self):
        for start,width in ((104,1),(103,2),(102,4),(105,4)):
            self.assertTrue(intersects(start,width,104,2))
            valid_access({"access":"READ","addr":start,"size":width},[(104,106,"node")])
        for start,width in ((103,1),(100,4),(106,1)):
            self.assertFalse(intersects(start,width,104,2))
        with self.assertRaises(ValueError):
            valid_access({"access":"READ","addr":103,"size":3},[(104,106,"node")])

    def test_degree_and_slot_negative(self):
        row=bytes.fromhex("01183a01230122012501")
        self.assertEqual(independent_candidates(row),[314])
        self.assertNotEqual(independent_candidates(bytes([2])+row[1:]),[314])
        self.assertNotEqual(independent_candidates(row),[int.from_bytes(row[4:6],"little")])

    def test_off_by_one_and_overflow(self):
        a=[(1,0),(3,0)]; b=[(1,0),(2,0),(3,0)]
        remap_validate(a,b,[0,2],1)
        for ids in ([0,1],[0,65536],[1,2]):
            with self.assertRaises(ValueError):remap_validate(a,b,ids,1)

    def test_index_width(self):
        self.assertEqual(read_index(b"\x23\x01\0\0",0),291)
        for width in (1,4):
            with self.assertRaises(ValueError):read_index(b"\x23\x01\0\0",0,width)
        with self.assertRaises(ValueError):read_index(b"\0",0)

    def test_path_order_and_unknown(self):
        a=[(1,0),(3,0),(2,0)]
        with self.assertRaises(ValueError):sort_validate(a)
        self.assertIsNone(independent_binary(a,{},(2,0,0)))
        self.assertFalse(permit_write("UNKNOWN"))
        self.assertFalse(permit_write("S0_REMAP_MODEL_VERIFIED"))
        self.assertTrue(permit_write("ONE_STREET_PATCH_READY"))

    def test_s1_s5_incomplete_reference(self):
        raw=struct.pack("<HB5HI",1,1,0x2000,0,0,1,0,0)
        s=[0,0,3,3,3,3,17]; c=[2,1,1,0,2,1]
        refs,sec=indexes(raw,s,c,[0,2])
        audit_reference_coverage(raw,s,c,refs,sec)
        link_validate(refs,[0,2])
        with self.assertRaises(ValueError):audit_reference_coverage(raw,s,c,refs[:-1],sec)
        broken=[dict(refs[0],new=1),refs[1]]
        with self.assertRaises(ValueError):link_validate(broken,[0,2])

    def test_absoluterun_can_decode_but_breaks_order(self):
        a=[(1,0),(3,0)]
        payload=coordinates_payload(a)+struct.pack("<Hii",0,2,0)
        decoded,runs=coord_reader(payload,3,True)
        self.assertEqual(decoded,a+[(2,0)])
        self.assertEqual(len(runs),2)
        with self.assertRaises(ValueError):sort_validate(decoded)
