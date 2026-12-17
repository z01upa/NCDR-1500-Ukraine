import unittest
from tools.ncdr219_s4 import mapping_validate
from tools.ncdr219_decision import assert_verified

class NCDR219Negative(unittest.TestCase):
    def setUp(self):
        self.s4=dict(live_complete=True,slot_safe=True)
        self.s6=dict(opaque_domains_resolved=True)
        self.ext=dict(all_external_closed=True)
        self.m=dict(new_s4_encoding_verified=True)
    def test_missing_mapping(self):
        with self.assertRaisesRegex(ValueError,"incomplete"):
            mapping_validate(["a","b","c"],["a",None,"b","c"],[0,2],1)
    def test_shifted_s4_physical_record_wrong(self):
        with self.assertRaisesRegex(ValueError,"moved incorrectly"):
            mapping_validate(["a","b","c"],["a",None,"c","b"],[0,2,3],1)
    def test_untyped_s6_word_blocks(self):
        with self.assertRaisesRegex(ValueError,"VERIFIED"):
            assert_verified(True,self.s4,dict(key_verified=True),self.ext,self.m)
    def test_unresolved_external_blocks(self):
        with self.assertRaisesRegex(ValueError,"VERIFIED"):
            assert_verified(True,self.s4,self.s6,dict(grid_verified=True),self.m)
    def test_slice_not_live_blocks(self):
        with self.assertRaisesRegex(ValueError,"VERIFIED"):
            assert_verified(True,dict(inner_loop=True,live_complete=False),self.s6,self.ext,self.m)
    def test_verified_not_derived_from_index_only(self):
        with self.assertRaisesRegex(ValueError,"VERIFIED"):
            assert_verified(True,self.s4,self.s6,self.ext,dict(mapping_verified=True))
