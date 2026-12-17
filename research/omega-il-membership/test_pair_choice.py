import unittest
from pair_choice import preference

class Distance(unittest.TestCase):
    def test_reference_choice_depends_on_hypothesis(self):
        a=preference((0,0),(10,0),(0,0,20,0))
        self.assertEqual(a,{'min_closer':1,'center_farther':1,'max_farther':1})
    def test_direction_changes_comparison(self):
        a=preference((10,0),(0,0),(0,0,20,0))
        self.assertEqual(a,{'min_farther':1,'center_closer':1,'max_closer':1})
    def test_ties_not_called_closer(self):
        self.assertIn('center_tie',preference((0,0),(9,0),(0,0,9,0)))
