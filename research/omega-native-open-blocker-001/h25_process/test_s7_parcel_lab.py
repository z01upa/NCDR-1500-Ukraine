"""Test the decoded-parcel writer without any ROM or user media."""
import struct
import unittest
from s7_parcel_lab import install_decoded, ROW

def layout(data):
    index = [struct.unpack_from("<HH", data, 4*i) for i in range(11)]
    offsets = [p[0] for p in index]+[len(data)]
    return {"index": index, "sections": [data[a:b] for a,b in zip(offsets,offsets[1:])],
            "nodes": {0: 1}, "edges": (1,2), "coordinates": [(10,20)], "secondary": [], "runs": []}

def fixture(tail_size=5):
    data = b"abcd"
    idx = [(46 if i < 6 else 50, 0) for i in range(11)]
    return b"".join(struct.pack("<HH", *p) for p in idx)+struct.pack("<H",tail_size)+data+b"x"*tail_size

class DecodedParcel(unittest.TestCase):
    def test_insert_preserves_payload_and_late_offsets(self):
        src=fixture()
        output, after, records=install_decoded(src, ROW.pack(1,0,2), layout, 3)
        self.assertEqual(records, ((1,0,2),))
        self.assertEqual(after, layout(output))
        self.assertEqual(after["index"][7:], [(50,1),(57,0),(57,0),(57,0)])
        self.assertEqual(after["sections"][10], b"xxxxx")
        self.assertEqual(after["sections"][5], b"abcd")

    def test_reject_extents(self):
        src=fixture(65535-50)
        with self.assertRaisesRegex(ValueError, "uint16"):
            install_decoded(src, ROW.pack(0,0,0), layout, 1)
        with self.assertRaisesRegex(ValueError, "wire extent"):
            install_decoded(fixture(), bytes(6), layout, 1)

    def test_reject_bad_associations(self):
        for bad in (ROW.pack(2,0,0), ROW.pack(1,0,3), ROW.pack(1,1,0),
                    ROW.pack(1,0,0)*2, ROW.pack(1,0,0)+ROW.pack(1,0,1),
                    ROW.pack(1,0,0)+ROW.pack(0,0,0)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                install_decoded(fixture(), bad, layout, 3)

    def test_never_replace_address_table(self):
        row=ROW.pack(0,0,0)
        first=install_decoded(fixture(),row,layout,1)[0]
        with self.assertRaisesRegex(ValueError, "existing addresses"):
            install_decoded(first,row,layout,1)

if __name__ == "__main__":
    unittest.main()
