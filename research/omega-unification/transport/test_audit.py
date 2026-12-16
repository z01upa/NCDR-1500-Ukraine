import unittest
from audit import directions,node_review,metres
class Contract(unittest.TestCase):
    def test_precedence(self):
        self.assertEqual(directions({'motorcar':'yes','motor_vehicle':'no','oneway':'-1'}),((-1,),None))
        self.assertFalse(directions({'motorcar':'no','access':'yes','oneway':'no'})[0])
    def test_unknowns(self):
        self.assertFalse(directions({'oneway':'no'})[0])
        self.assertFalse(directions({'access':'yes','oneway':'no','oneway:conditional':'yes @ (Mo)'})[0])
        self.assertTrue(node_review({'barrier':'bollard'}))
    def test_metric(self):
        self.assertAlmostEqual(metres((0,0),(0,.001)),110.574,places=2)
