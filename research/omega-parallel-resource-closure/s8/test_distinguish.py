import unittest
from distinguish import compare


class Pair(unittest.TestCase):
    a = ((0, 0), (10, 0))
    b = tuple(reversed(a))

    def test_orientation(self):
        self.assertEqual(compare(self.a, self.b, self.a, ((1,0),(9,0)), 1), "A_CONSISTENT_ONLY")
        self.assertEqual(compare(self.a, self.b, self.b, self.b, 1), "B_CONSISTENT_ONLY")

    def test_abstentions(self):
        self.assertEqual(compare(self.a, self.b, self.a, None, 1), "UNKNOWN")
        self.assertEqual(compare(self.a, self.b, self.a, self.b, 1), "UNSTABLE")
        self.assertEqual(compare(self.a, self.b, self.a, self.a, 5), "UNRESOLVED")
        middle = ((5,0),(5,0))
        self.assertEqual(compare(self.a, self.b, middle, middle, 1), "NEITHER")

    def test_invalid(self):
        for t in (0, -1, True, float('inf'), float('nan')):
            with self.assertRaises(ValueError):
                compare(self.a, self.b, self.a, self.a, t)
        with self.assertRaises(ValueError):
            compare(self.a, self.b, self.a, ((False,0),(10,0)), 1)
