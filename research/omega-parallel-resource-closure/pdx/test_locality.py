import unittest
from locality import predict,nearest
class Heldout(unittest.TestCase):
    def test_filters(self):
        t=((0,0),{2,5},{'A'},2)
        for row in [t, ((0,0),{2,5},{'B'},2), ((1,1),{2,5},{'A'},2), ((1,1),{2,6},{'B'},2)]:
            self.assertIsNone(predict(t,[row]))
    def test_abstain(self):
        t=((0,0),{2,5},{'A'},2)
        a=((1,1),{2,5},{'B'},5)
        b=((2,2),{2,5},{'C'},2)
        self.assertEqual(predict(t,[a]),5)
        self.assertIsNone(predict(t,[a,b]))

    def test_geographic_distance_and_tie(self):
        t=((0,0),{2,5},{'self'},2)
        near=((2,0),{2,5},{'a'},5)
        far=((0,3),{2,5},{'b'},2)
        tie=((0,2),{2,5},{'c'},2)
        leak=((1,0),{2,5},{'self'},2)
        self.assertEqual(nearest(t,[near,far,leak]),5)
        self.assertIsNone(nearest(t,[near,far,tie]))
        self.assertEqual(nearest(t,[near,((0,2),{2,5},{'d'},5)]),5)
