"""Python-only independent controls; unchanged SH-4 proof is the replay CLI."""
import unittest
import struct
from types import SimpleNamespace

import native_route_join_014 as n


def row(parent, key, xy, side=0, upper=0, word=0, held=False):
    data=bytearray(n.NODE)
    struct.pack_into("<I",data,0,parent)
    struct.pack_into("<Iiih",data,0x14,key,*xy)
    struct.pack_into("<H",data,0x24,(upper<<8)|(side<<6)|(0x80 if held else 0))
    struct.pack_into("<I",data,0x28,word)
    return bytes(data)


class SolutionTests(unittest.TestCase):
    def test_forward_chain_head_includes_root_descriptor(self):
        nodes={1:row(0,10,(1,0,1),word=3),
               2:row(1,20,(2,0,0),upper=19,word=5),
               3:row(2,30,(7,5,0),upper=29,word=7)}
        self.assertEqual(n.wing_oracle(nodes,3,0),[(10,0,5),(20,19,5),(30,29,7)])

    def test_backward_wing_uses_parent_keys_and_current_high_byte(self):
        nodes={1:row(0,30,(7,5,0),side=1,word=3),
               2:row(1,20,(2,0,0),side=1,upper=19,word=5),
               3:row(2,10,(1,0,1),side=1,upper=29,word=7)}
        self.assertEqual(n.wing_oracle(nodes,3,1),[(20,29,7),(30,19,5)])

    def test_parent_cycle_refused(self):
        with self.assertRaisesRegex(ValueError,"acyclic"):
            n.parent_chain({1:row(2,10,(1,0,1)),2:row(1,20,(2,0,0))},1)

    def test_unowned_parent_refused(self):
        with self.assertRaisesRegex(ValueError,"owned"):
            n.parent_chain({1:row(2,10,(1,0,1))},1)

    def test_win_sh4_only_accepts_two_exact_typed_endpoints_and_other_direction(self):
        nodes={1:row(0,10,(1,0,1)),2:row(1,20,(2,0,0)),
               3:row(0,20,(2,0,0),side=1),4:row(3,10,(1,0,1),side=1)}
        self.assertTrue(n.opposite_oracle(nodes,2,4))
        nodes[4]=row(3,10,(1,0,1),side=0)
        self.assertFalse(n.opposite_oracle(nodes,2,4))
        nodes[4]=row(3,10,(1,0,0),side=1)
        self.assertFalse(n.opposite_oracle(nodes,2,4))
        nodes[4]=row(3,10,(1,0,1),side=1)
        nodes[3]=row(0,20,(2,0,1),side=1)
        self.assertFalse(n.opposite_oracle(nodes,2,4))

    def test_held_reverse_numeric_flag_not_an_admission(self):
        nodes={1:row(0,10,(1,0,1)),2:row(1,20,(2,0,0)),
               3:row(0,20,(2,0,0),side=1),4:row(3,10,(1,0,1),side=1,held=True)}
        self.assertFalse(n.opposite_oracle(nodes,2,4))

    def test_exact_physical_arms_and_nonconnected_key(self):
        points={1:(11,22,0),2:(11,22,1),3:(11,33,0)}
        e={1:(1,2),2:(2,3)}
        h={1:((1,0),),2:((1,1),(2,0)),3:((2,1),)}
        pg=SimpleNamespace(heads=h,local=points,
             slot=lambda a,k:next(i for i,p in enumerate(h[a]) if p[0]==k),
             local_far=lambda p:e[p[0]][1-p[1]],
             ends_at=lambda k,s:(e[k][s],False,points[e[k][s]]))
        n.verify_chain(pg,(1,2,3),(1,2))
        with self.assertRaisesRegex(ValueError,"S4/S5"):
            pg.local_far=lambda p:4
            n.verify_chain(pg,(1,2,3),(1,2))

    def test_repeated_fixture_edge_refused(self):
        with self.assertRaisesRegex(ValueError,"distinct"):
            n.verify_chain(None,(1,2,1),(11,11))


if __name__=="__main__":
    unittest.main()
