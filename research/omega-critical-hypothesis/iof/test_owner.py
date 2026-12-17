import unittest
from owner import bound,measure
class BoundsTest(unittest.TestCase):
    def test_owner_and_target_are_independent(self):
        self.assertEqual(bound((10,20,-5,6)),(5,20,10,26))
        r=measure((5,26),(5,20,10,26),(7,20,10,26),(6,20,12,28),(0,0,7,30))
        self.assertTrue(r['owner']);self.assertFalse(r['target']);self.assertFalse(r['shifted_owner']);self.assertTrue(r['shifted_target'])
