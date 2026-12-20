"""Tests of the physical IL join, without original address or firmware bytes."""
import struct
import unittest

import il_head_support_012 as il
from s8_layout_012 import Parcel, ROW, S5
from test_s8_layout_012 import parcel


def explicit(target, head):
    return struct.pack("<II3x", target, head) + b"T\0"


def fixture(*, flags=0, side=0):
    a = bytes([1 | side<<4]) + b"\0"*9
    b = bytes([0x11]) + b"\0"*9
    wire = parcel(**{"4": (a+b, 2), "5": (S5.pack(flags, 0, 1, 31), 1),
                     "7": (ROW.pack(0, 0, 3), 1),
                     "8": (ROW.pack(0, 0, 4)+b"\x0b\x04\x01\0", 1),
                     "9": (ROW.pack(0, 1, 5)+b"\x0b\x04\x01\0\0\0", 1)})
    return wire, Parcel.read(wire), {
        "nodes": {0: {"refs": [0]}, 1: {"refs": [0]}},
        "edges": [{"ends": [(False,0),(False,1)]}]}


class ILTests(unittest.TestCase):
    def test_explicit_iof_retains_order_and_offsets(self):
        blob = b"\0"*94 + explicit(7,111) + explicit(6,220)
        records, end = il.original_explicit(blob, 94, 2, 3, 9)
        self.assertEqual(records, ((7,111,94),(6,220,107)))
        self.assertEqual(end, len(blob))

    def test_explicit_iof_refuses_duplicate_target(self):
        blob = b"\0"*94 + explicit(7,111) + explicit(7,220)
        with self.assertRaisesRegex(ValueError,"association"):
            il.original_explicit(blob, 94, 2, 3, 9)

    def test_form_join_and_independent_raw_scan(self):
        raw, view, graph = fixture()
        refs = il.side_evidence(view,graph,0)
        rows, unknown = il.index(view)
        self.assertEqual(il.forms(refs, rows, unknown, 3), 1)
        self.assertEqual(il.forms(refs, rows, unknown, 4), 2)
        self.assertIsNone(il.forms(refs, rows, unknown, 5))
        self.assertEqual(il.read_participant_direct(raw,refs,3), 1)
        self.assertEqual(il.read_participant_direct(raw,refs,4), 2)
        with self.assertRaisesRegex(ValueError,"unsupported heading"):
            il.read_participant_direct(raw,refs,5)

    def test_wrong_arm_side_is_not_a_proven_head(self):
        _, view, graph = fixture(side=1)
        with self.assertRaisesRegex(ValueError,"storage side"):
            il.side_evidence(view,graph,0)

    def test_external_arm_keeps_head_out_of_sample(self):
        _, view, graph = fixture(flags=0x1000)
        self.assertIsNone(il.side_evidence(view,graph,0))


if __name__ == "__main__":
    unittest.main()
