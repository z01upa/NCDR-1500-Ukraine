from unittest import TestCase
from collections import Counter
from discriminate import check
class TestControl(TestCase):
    def test_same_owner_and_head_positives_and_omissions(self):
        c=Counter()
        check({0:{0:{3},1:{4},2:{5},3:{6}}},[(2,2)],[True,False,False,False],{(0,1,0)},
              [(0,0,9,9),(0,0,2,2),(1,1,3,3),(4,4,9,9)],c)
        self.assertEqual((c['matched_TP'],c['matched_FP'],c['matched_TN'],c['matched_FN']),(1,1,1,0))
    def test_same_arm_not_eligible(self):
        c=Counter()
        check({0:{0:{3},1:{3}}},[(2,2)],[True,False],{(0,1,0)},[(0,0,3,3)]*2,c)
        self.assertFalse(c)
