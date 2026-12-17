from dataclasses import replace
import unittest
from point195 import Feature,encode_point195

class Point(unittest.TestCase):
    a=Feature(195,7,0,(7,2),0,b'TEST',((7,2),(7,2)))
    def test_point(self):
        for l in (1,2,3):self.assertTrue(encode_point195(self.a,l))
    def test_polyline_rejected(self):
        with self.assertRaises(ValueError):encode_point195(replace(self.a,points=((7,2),(8,2))),1)
    def test_wrong_level_flags_label(self):
        for f,l in [(self.a,0),(replace(self.a,flags=0),2),(replace(self.a,label=b''),3)]:
            with self.assertRaises(ValueError):encode_point195(f,l)
