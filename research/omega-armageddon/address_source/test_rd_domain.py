import struct
import unittest
from rd_domain import compare, domain

class TestAudit(unittest.TestCase):
    def test_name_domain_and_unclaimed_new_edges(self):
        b=bytearray(154)
        struct.pack_into('<HII',b,84,4,1,154)
        b[118:123]=b'ALPHA'
        keys=domain(b)
        idx={'ALPHA':[0,0,{'Name':[[1,0,8]]}]}
        r=compare(keys,idx,[(1,0,22,25),(2,0,24,25)])
        self.assertEqual(r['target_occurrences_without_prior_address_claim'],1)
        self.assertEqual(r['prior_occurrences_absent'],0)
        self.assertFalse(r['native'])
        self.assertEqual(compare(keys,idx,[(2,0,22,25)])['prior_occurrences_absent'],1)
        for bad_idx,bad_rows in [({'BETA':idx['ALPHA']},[(1,0,22,25)]),
                                 (idx,[(1,0,22,25),(1,0,22,30)]),
                                 ({'ALPHA':[0,0,{'Name':[[1,0,8]],'Other':[[1,0,9]]}]},[])]:
            with self.assertRaises(ValueError):compare(keys,bad_idx,bad_rows)
        with self.assertRaises(ValueError):domain(b[:-1])
