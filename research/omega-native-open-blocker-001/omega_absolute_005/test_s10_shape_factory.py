import unittest
from struct import pack

from s10_shape_factory import encode, verify_bounded


class ShapeWire(unittest.TestCase):
    def test_contiguous_s5_prefix_and_final_anchor(self):
        a=[(0,1),(20,5),(35,4),(100000,100000)]
        b=[(2,4),(5,1),(8,1)]
        sec=encode({1:a,0:b},bytes_before_s10=46)
        self.assertEqual(sec.shaped_ordinals,(0,1))
        self.assertEqual(sec.wire,pack("<HHHhhhhhh",6,10,18,3,-3,20,4,15,-1))
        self.assertEqual(verify_bounded(sec.wire,(0,1),{0:(b[0],b[-1]),1:(a[0],a[-1])}),
                         {0:tuple(b),1:tuple(a)})

    def test_negative_and_positive_delta_bounds(self):
        b=((100,10000),(32867,42767),(40000,70000))
        a=((123456,5000000),(156223,4967232),(156999,4979999))
        self.assertEqual(verify_bounded(encode({0:a,1:b},bytes_before_s10=130).wire,
                         (0,1),{0:(a[0],a[-1]),1:(b[0],b[-1])}),{0:a,1:b})

    def test_gap_requires_reissued_graph_keys(self):
        g=((0,0),(1,1),(2,3))
        with self.assertRaisesRegex(ValueError,"shaped S5 prefix"):
            encode({0:g,2:g},bytes_before_s10=46)

    def test_positive_overflow_never_wraps(self):
        for points in ([(0,0),(32768,0),(2,0)],[(0,0),(0,32768),(0,2)]):
            with self.assertRaisesRegex(ValueError,"overflow"):
                encode({0:points},bytes_before_s10=46)

    def test_negative_overflow_never_wraps(self):
        for points in ([(0,0),(-32769,0),(2,0)],[(0,0),(0,-32769),(0,2)]):
            with self.assertRaisesRegex(ValueError,"overflow"):
                encode({0:points},bytes_before_s10=46)

    def test_do_not_change_graph_to_resolve_closed_or_zero_shape(self):
        for points in ([(0,0),(0,2),(0,0)],[(0,0),(0,0),(2,0)]):
            with self.assertRaisesRegex(ValueError,"coincident"):
                encode({0:points},bytes_before_s10=46)

    def test_size_budget_at_one_byte(self):
        a={0:[(0,0),(0,2),(2,2)]}
        self.assertEqual(len(encode(a,bytes_before_s10=65527).wire),8)
        with self.assertRaisesRegex(ValueError,"u16 extent"):
            encode(a,bytes_before_s10=65528)

    def test_wrong_key_or_bool_not_ordinal(self):
        for value in (4096,-1,True):
            with self.assertRaisesRegex(ValueError,"nonlocal"):
                encode({value:[(0,0),(0,2),(2,2)]},bytes_before_s10=46)

    def test_unbounded_endpoint_and_empty_shaped_record_refused(self):
        with self.assertRaisesRegex(ValueError,"geographic"):
            encode({0:[(0,0),(0,2),(2,9000001)]},bytes_before_s10=46)
        with self.assertRaisesRegex(ValueError,"interior"):
            encode({0:[(0,0),(0,2)]},bytes_before_s10=46)

    def test_trailing_bytes_and_unresolved_anchors(self):
        sec=encode({0:[(0,0),(0,2),(2,2)]},bytes_before_s10=46)
        with self.assertRaisesRegex(ValueError,"offsets"):
            verify_bounded(sec.wire+b"\x00",(0,),{0:((0,0),(2,2))})
        with self.assertRaisesRegex(ValueError,"anchors"):
            verify_bounded(sec.wire,(0,),{})

    def test_unshaped_requires_no_wire(self):
        self.assertEqual(encode({},bytes_before_s10=65535).wire,b"")
        with self.assertRaisesRegex(ValueError,"extra"):
            verify_bounded(b"\x00",(),{})


if __name__ == "__main__":
    unittest.main()
