import struct
import unittest
from multiplicity import count_parcel
from writer import transplant_same_edge_domain


def parcel(rows):
    a = 46 + 2*14
    b = a + len(rows)*11
    dirs = [(46,0)]*5 + [(46,2), (a,0), (a,0), (a,len(rows)), (b,0), (b,0)]
    return b''.join(struct.pack('<HH',*entry) for entry in dirs)+b'\0\0'+b'\0'*28+b''.join(
        struct.pack('<HBII',e,0,r,w) for e,r,w in rows)


class Multiplicity(unittest.TestCase):
    def test_same_physical_edge_multiple_domains_even_same_word(self):
        control = parcel([(0,0,65536),(0,0,65536),(0,1,65536),(1,0,65537)])
        c = count_parcel(control, b'\x00\x01')
        self.assertEqual(c["s8_rows"],4)
        self.assertEqual(c["labelled_physical_edges"],2)
        self.assertEqual(c["exact_duplicate_rows"],1)
        self.assertEqual(c["multi_rd_edges"],1)
        self.assertEqual(c["multi_rd_mixed_iof_mode_edges"],1)
        self.assertEqual(c["same_word_multiple_rd_groups"],1)
        self.assertEqual(c["max_rd_per_edge"],2)
        c = count_parcel(control, b'\x01\x01')
        self.assertEqual(c["multi_rd_mixed_iof_mode_edges"],0)

    def test_opaque_relocation_does_not_flatten_rd_labels(self):
        src = parcel([(0,0,65536),(0,1,65536),(0,1,65537)])
        revision = (b'synthetic RD', b'synthetic IOF')
        actual = transplant_same_edge_domain(src, parcel([]), 2, 2,
                  source_revision=revision, target_revision=revision)
        self.assertEqual(actual, src)
        self.assertEqual(count_parcel(actual, b'\x00\x01')["s8_rows"], 3)
        self.assertEqual(count_parcel(actual, b'\x00\x01')["multi_rd_mixed_iof_mode_edges"], 1)

    def test_reject_reference_outside_iof_domain(self):
        with self.assertRaisesRegex(ValueError,'reference'):
            count_parcel(parcel([(0,2,65536)]), b'\x00\x01')


if __name__=='__main__':
    unittest.main()
