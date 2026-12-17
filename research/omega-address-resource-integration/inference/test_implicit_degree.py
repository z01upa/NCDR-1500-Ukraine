from struct import pack, pack_into
import unittest
from implicit_degree import local_pairs, measure

class HypothesisTests(unittest.TestCase):
    def parcel(self):
        b=bytearray(96)
        pack_into('<HHH',b,20,46,2,74)
        pack_into('<HHH',b,32,74,2,96)
        pack_into('<HH',b,52,0,1)
        pack_into('<HH',b,66,0,2)
        pack_into('<HBII',b,74,0,0,0,1)
        pack_into('<HBII',b,85,1,0,1,1)
        return b
    def test_two_distinct_watermarked_keys_at_same_head(self):
        self.assertEqual(list(local_pairs(self.parcel(),2)),[(0,{1}),(1,{0})])
        i=bytes(94)+pack('<IHIH',0,32768,0,32769)
        self.assertEqual(measure(i,[self.parcel()])['implicit']['observed_gt_count'],1)
    def test_nonlocal_endpoint_not_counted(self):
        b=self.parcel()
        pack_into('<H',b,60,0x1000)
        self.assertEqual(list(local_pairs(b,2)),[])
    def test_invalid_road_ref_rejected(self):
        with self.assertRaises(ValueError):
            list(local_pairs(self.parcel(),1))
