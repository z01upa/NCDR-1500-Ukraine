import unittest

import author_turn_014 as author
import wide_turn_014 as wide


class WideTurnTests(unittest.TestCase):
    def setUp(self):
        self.src=wide.new_object()
        self.graph=author.compile_graph(self.src)

    def pair(self,which):
        baseline=author.body_baseline(self.graph,which)
        plan=author.bind_plan(self.graph,which,baseline)
        return baseline,plan,author.edit(self.graph,which,baseline,plan)

    def test_continuation_is_not_a_head_key(self):
        rows=self.graph.physical_rows("A")
        self.assertEqual(len(rows),10)
        self.assertEqual(rows[:3],("HUB",None,"END0"))
        p,_,_=self.pair("A")
        at=author.u16(p,20)
        self.assertEqual((author.u16(p,at+6),author.u16(p,at+8)),(0,2))
        self.assertEqual(author.u16(p,18),10)

    def test_s4_full_width_side_order(self):
        for label,want in (("A",0xaa),("B",0x55)):
            p,_,_=self.pair(label)
            at=author.u16(p,16)
            self.assertEqual(p[at:at+2],bytes([8,want]))

    def test_highest_bit_moves_to_correct_candidate(self):
        a,pa,qa=self.pair("A")
        b,pb,qb=self.pair("B")
        changes=lambda pp:[k for k,old,new in pp.changes if (old^new)&0x80]
        self.assertEqual(changes(pa),[author.u16(a,20)+14*3+5])
        self.assertEqual(changes(pb),[author.u16(b,20)+14*7+5])
        self.assertEqual(author.readback(self.graph,"A",qa,a,wide.EXPECTED),
                         author.readback(self.graph,"B",qb,b,wide.EXPECTED))

    def test_ninth_arm_is_never_truncated(self):
        self.src["nodes"].append(["END8",200040,200095,0])
        self.src["edges"].append(["E8","HUB","END8",4,0])
        with self.assertRaisesRegex(ValueError,"bounded S4 heads"):
            author.compile_graph(self.src)

    def test_mask_at_wrong_far_side_is_outside_singleton(self):
        b,_,_=self.pair("A")
        bad=bytearray(b)
        bad[author.u16(b,20)+14*3+4] |= 128
        with self.assertRaisesRegex(ValueError,"out-of-scope slot"):
            author.readback(self.graph,"A",bytes(bad),b,wide.EXPECTED)

    def test_even_a_typed_match_requires_current_slot_order(self):
        a,pa,_=self.pair("A")
        b,_,_=self.pair("B")
        with self.assertRaisesRegex(ValueError,"stale ordering"):
            author.edit(self.graph,"B",b,pa)
        self.assertNotEqual(a,b)


if __name__=="__main__":
    unittest.main()
