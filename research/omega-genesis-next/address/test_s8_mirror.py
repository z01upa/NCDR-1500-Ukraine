import unittest
from s8_mirror import compare,orient

class Controls(unittest.TestCase):
    def test_reversal(self):
        a=[(4,(10<<16)|0x20c)]
        b=[(4,(12<<16)|0xfec3)]
        self.assertEqual(compare(a,b,True),'normalized_only')
        self.assertEqual(compare(a,b,False),'neither')
        self.assertEqual(compare(a,a,True),'raw_only')

    def test_rd_and_cardinality(self):
        self.assertEqual(compare([(1,123)],[(2,123)],False),'rd_or_count_diff')
        self.assertEqual(compare([(1,123)],[],False),'rd_or_count_diff')
        self.assertEqual(compare([],[],False),'empty')

    def test_multiset(self):
        a=[(4,0x12345678),(3,0x98765432)]
        self.assertEqual(compare(a,list(reversed(a)),False),'both')
        for bit in range(32):
            self.assertEqual(compare(a,[(4,a[0][1]^(1<<bit)),a[1]],False),'neither')
