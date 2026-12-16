from priority import policy
import unittest
class Rules(unittest.TestCase):
    def test_only(self):
        turns={(i,j) for i in range(6) for j in range(6)}
        self.assertEqual(policy(turns,[1],[2],'only_straight_on'),{(1,j) for j in (0,1,3,4,5)})
        self.assertEqual(policy(turns,[1],[1],'no_u_turn'),{(1,1)})
    def test_reject(self):
        for a,b,r in [([], [2],'no_left_turn'),([1,4],[2],'only_straight_on'),([1],[2,4],'no_right_turn'),([1],[3],'no_u_turn'),([1],[2],'unknown')]:
            with self.assertRaises(ValueError):policy({(1,2)},a,b,r)
