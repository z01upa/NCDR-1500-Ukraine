from struct import pack
import unittest
from rebuild_bounds import box,audited

class Bounds(unittest.TestCase):
    pts = [(-5,12),(2,4),(20,15)]
    def record(self, geometry, tail=b'LAB'):
        return bytes(8)+pack('<4i',*geometry)+tail
    def test_tight_minimal_rectangle(self):
        self.assertEqual(box(self.pts),(-5,4,25,11))
        audited(self.record((-5,12,0,0)),self.record(box(self.pts)),self.pts)
    def test_old_point_window_rejected(self):
        a=self.record((-5,12,0,0))
        with self.assertRaises(ValueError):audited(a,a,self.pts)
    def test_forged_label_rejected(self):
        a=self.record(box(self.pts))
        with self.assertRaises(ValueError):audited(a,self.record(box(self.pts),b'OTHER'),self.pts)
    def test_loose_rectangle_rejected(self):
        with self.assertRaises(ValueError):audited(self.record(box(self.pts)),self.record((-6,4,28,11)),self.pts)
