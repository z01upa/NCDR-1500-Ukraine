import unittest
from typ import compose
class TypeTest(unittest.TestCase):
    def test_label_bounds(self):
        self.assertEqual(compose(b'RD',b''),b'RD')
        self.assertEqual(compose(b'RD',b'RUE'),b'RD RUE')
        self.assertEqual(compose(b'A'*43,b'XYZ'),b'A'*43+b' X')
        self.assertNotEqual(compose(b'A'*43,b'XYZ'),b'A'*43+b' XY')
