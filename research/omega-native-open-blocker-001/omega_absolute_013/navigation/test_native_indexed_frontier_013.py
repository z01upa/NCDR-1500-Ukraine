"""Independent Python controls of the bounded caller, not native evidence."""
import struct
import unittest

import native_indexed_frontier_013 as nav


class IndexCallerTests(unittest.TestCase):
    def test_typed_tail_is_signed_and_not_padding(self):
        wire=struct.pack("<iihxx",-123,456,-2)
        self.assertEqual(nav.typed(wire,0),(-123,456,-2))
        self.assertNotEqual(nav.typed(wire,0),(-123,456,65534))

    def test_ordinary_scalar_order_reverses_across_sides(self):
        a=(19,7,-3)
        b=(25,31,2)
        self.assertEqual(nav.selector(a,b,1),83)
        self.assertEqual(nav.selector(b,a,0),83)
        self.assertEqual(nav.selector(a,b,0),15888)

    def test_shift_uses_low_four_bits_and_unsigned_result(self):
        self.assertEqual(nav.selector((31,-1,0),(13,3,-2),1),0xffff800b)
        self.assertEqual(nav.selector((0,0,0),(1,0,-1),1),0)

    def test_equal_xy_is_not_full_endpoint_identity(self):
        a=(24,100,1)
        b=(24,100,0)
        origin=(11,30,7)
        self.assertEqual(nav.selector(origin,a,0),nav.selector(origin,b,0))
        self.assertNotEqual(a,b)

    def test_bounded_bucket_chain(self):
        nodes={123:bytes(nav.NODE),345:nav.word(bytes(nav.NODE),4,123)}
        i=nav.NativeIndex(None,nodes,count=1)
        i.table=nav.w32(345)
        self.assertEqual(i.chain(0),[345,123])
        with self.assertRaisesRegex(ValueError,"outside owner"):
            i.chain(1)

    def test_invalid_chain_not_entered(self):
        i=nav.NativeIndex(None,{123:nav.word(bytes(nav.NODE),4,123)},count=1)
        i.table=nav.w32(123)
        with self.assertRaisesRegex(ValueError,"bounded, acyclic"):
            i.chain(0)
        i.table=nav.w32(456)
        with self.assertRaisesRegex(ValueError,"bounded, acyclic"):
            i.chain(0)

    def test_stale_nonzero_candidate_scalar_rejected_before_leaf(self):
        i=nav.NativeIndex(None,{},count=1)
        c=nav.word(bytes(76),0x40,123)
        with self.assertRaisesRegex(ValueError,"stale typed candidate cache"):
            i.locate(bytes(0x4c),c,0)

    def test_invalid_capacity_rejected(self):
        for count in (0,32):
            with self.assertRaisesRegex(ValueError,"bucket extent"):
                nav.NativeIndex(None,{},count=count)


if __name__=="__main__":
    unittest.main()
