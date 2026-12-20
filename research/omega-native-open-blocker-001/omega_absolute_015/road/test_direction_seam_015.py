import unittest

import author_seam_015 as a
import direction_seam_015 as d
from test_author_seam_015 import MetricAndScope


class TestDirectionSeam(unittest.TestCase):
    def setUp(self):
        self.model=a.parse_model(a.fixture(),MetricAndScope)
        self.data,self.panes,self.bind=a.compile_layout(self.model,0)
        self.pair=self.bind["reciprocals"][0]

    def test_opposite_end_marker_controls_departure(self):
        for part,expect in (("A",0x200),("B",0x100)):
            cb,bit=d.remove_marker(self.panes,self.bind,part)
            self.assertEqual(bit,expect)
            for p in a.PARTS:
                edge=self.pair[p]["edge"]
                self.assertEqual(self.panes[p].s5[edge][0]^cb[p].s5[edge][0],bit)
                self.assertEqual(cb[p].s5[edge][0] & 0x300,0x300^bit)
                self.assertEqual(self.panes[p].s5[edge][1:],cb[p].s5[edge][1:])

    def test_complementary_capsule_pairing_after_both_edits(self):
        cb,_=d.remove_marker(self.panes,self.bind,"A")
        self.assertEqual(a.reciprocal(cb["A"],cb["B"]),{1:3,2:0})
        with self.assertRaisesRegex(ValueError,"reciprocal"):
            a.reciprocal(cb["A"],self.panes["B"])

    def test_strict_reader_does_not_silently_allow_direction_drift(self):
        cb,_=d.remove_marker(self.panes,self.bind,"B")
        with self.assertRaisesRegex(ValueError,"fixture edge fields"):
            a.read_body(cb["B"].raw)

    def test_stale_baseline_digest_is_not_an_authority(self):
        cb,_=d.remove_marker(self.panes,self.bind,"B")
        with self.assertRaisesRegex(ValueError,"stale"):
            a.lookup(self.bind,cb,"A",1,0,(502320,806009,-3))

    def test_scope_to_authorial_blue_only(self):
        cb,_=d.remove_marker(self.panes,self.bind,"A")
        for p in a.PARTS:
            edge=self.bind["reciprocals"][1][p]["edge"]
            self.assertEqual(self.panes[p].s5[edge],cb[p].s5[edge])
        with self.assertRaisesRegex(ValueError,"unknown fictional direction"):
            d.remove_marker(self.panes,self.bind,"unsurveyed")


if __name__=="__main__":
    unittest.main()
