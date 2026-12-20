import unittest

from atlas_l15 import H,W,integer_hypot,label_oracle,tz,viewport


class LabelIntakeOracle(unittest.TestCase):
    def test_signed_truncation_is_not_floor(self):
        self.assertEqual([tz(i,4) for i in (-5,-4,-1,0,1,4,5)],[-1,-1,0,0,0,1,1])

    def test_view_rotation(self):
        c=(100,200); p=(132,216)
        view=[viewport(c,512,turn,None)[1](p) for turn in range(4)]
        self.assertEqual(view,[(180,94),(154,80),(140,106),(166,120)])
        self.assertEqual(viewport(c,512,0,None)[1](c),(W//2,H//2))

    def test_view_invalid_inputs(self):
        for extent,turn in ((True,1),(2,0),(512,4),(100001,0)):
            with self.subTest(extent=extent,turn=turn),self.assertRaises(ValueError):
                viewport((10,20),extent,turn,None)

    def test_shield_prefixes(self):
        q=(100,100)
        for label,style,text in ((b'US-701',1,b'7O1'),(b'US 701',1,b'7O1'),
                                 (b'I-107',2,b'1O7'),(b'I 107',2,b'1O7'),
                                 (b'N-701',3,b'N-7O1')):
            self.assertEqual(label_oracle(label,q,q,1),(100,100,style,(0,0,-1,0,1),text))

    def test_punctuation_not_stripped_by_prefix_alone(self):
        q=(100,100)
        self.assertEqual(label_oracle(b'US*70',q,q,1)[2:],(3,(0,0,-1,0,1),b'US*7O'))

    def test_absolute_second_point_not_centered_candidate(self):
        self.assertEqual(label_oracle(b'N-701',(50,100),(160,70),0)[:2],(160,70))

    def test_centering_clips_while_second_point_inside(self):
        self.assertIsNone(label_oracle(b'N-701',(8,100),(8,100),1))
        self.assertEqual(label_oracle(b'N-701',(20,100),(20,100),1)[:2],(20,100))

    def test_computed_length_limit_applies_without_prefix(self):
        p=(100,100)
        self.assertIsNone(label_oracle(b'N-12345',p,p,1))
        self.assertIsNotNone(label_oracle(b'I-12345',p,p,1))

    def test_reviewed_span_math_is_refined_not_floor_sqrt(self):
        self.assertEqual([integer_hypot(*p) for p in ((0,0),(3,4),(30,-9),(-30,9),(36000,48000))],
                         [0,5,31,31,60000])

    def test_clip_bottom(self):
        self.assertIsNone(label_oracle(b'A',(50,250),(60,230),0))
        self.assertEqual(label_oracle(b'A',(50,195),(60,175),0)[:2],(60,175))


if __name__=="__main__":
    unittest.main()
