import unittest
from turn_crosscheck_009 import directed_steps


class TestTurns(unittest.TestCase):
    def setUp(self):
        self.mapping={
            (1,9,0):{"source":[1,9,0,3000,1000],"copies":[[1,3,58,1,0],[2,7,58,1,0]]},
            (2,8,0):{"source":[2,8,0,1000,5000],"copies":[[2,8,29,None,None]]},
        }
        self.correct=[[1,9,0,1,-1,[[1,3],[2,7]]],[2,8,0,1,1,[[2,8]]]]

    def test_serialized_sign_is_distinct_from_source_order(self):
        self.assertEqual([x[1:] for x in directed_steps(self.correct,self.mapping)],[(3000,1000),(1000,5000)])

    def test_omitting_reciprocal_key_is_rejected(self):
        self.correct[0][-1].pop()
        with self.assertRaisesRegex(ValueError,"misses or reuses"):
            directed_steps(self.correct,self.mapping)

    def test_reversing_unverified_step_is_rejected(self):
        self.correct[1][3:5]=[-1,-1]
        with self.assertRaisesRegex(ValueError,"discontinuity"):
            directed_steps(self.correct,self.mapping)

    def test_bad_stored_sign_is_rejected(self):
        self.correct[0][4]=1
        with self.assertRaisesRegex(ValueError,"storage orientation"):
            directed_steps(self.correct,self.mapping)

    def test_wrong_osm_version_is_rejected(self):
        self.correct[0][1]=8
        with self.assertRaisesRegex(ValueError,"unknown occurrence"):
            directed_steps(self.correct,self.mapping)
