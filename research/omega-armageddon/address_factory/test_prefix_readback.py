from struct import pack
from unittest import TestCase
from prefix_readback import check_trie


class PrefixReadback(TestCase):
    def fixture(self):
        keys=(b'A', b'AB', b'AC')
        rt_body=pack('<III',0,2,5)+b''.join(pack('<BIBII',*r) for r in (
            (42,1,1,0,3),(65,2,3,0,3),(0,0,0,0,1),(66,0,0,1,1),(67,0,0,2,1)))
        rt=bytes(84)+pack('<HII',22,0,94+len(rt_body))+rt_body
        rl=bytes(84)+pack('<HII',21,3,0)+b''.join(pack('<I3x46s8x',i,k) for i,k in enumerate(keys))
        rd=bytes(84)+pack('<HII',4,3,274)+b''.join(pack('<24x36s',k) for k in keys)
        return rt,rl,rd,keys

    def test_complete_prefixes_and_negatives(self):
        p=check_trie(*self.fixture())
        self.assertEqual((p['exact_queries'],p['unique_prefix_queries'],p['exact_prefix_terminals']),(3,3,1))
        self.assertEqual(p['negative_queries'],6)

    def test_no_overlapping_child_or_swapped_rl(self):
        a=list(self.fixture())
        x=bytearray(a[0]);x[106+3*14+6]=0
        a[0]=bytes(x)
        with self.assertRaises(ValueError):
            check_trie(*a)
        a=list(self.fixture());x=bytearray(a[1]);x[94+61]=2;a[1]=bytes(x)
        with self.assertRaisesRegex(ValueError,'identity'):
            check_trie(*a)
