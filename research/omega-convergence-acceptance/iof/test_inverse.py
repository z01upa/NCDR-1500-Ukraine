import struct
from unittest import TestCase
from inverse import audit

HEADER=b'\0'*94

def sample(reverse_key=58, flag=0x8000):
    return (HEADER+struct.pack('<IHIHIHIH',94,2,118,2,0,flag,0,0x8002),
            HEADER+struct.pack('<II4xII4xII4xII4x',1,58,2,77,0,reverse_key,2,88))

class AuditTest(TestCase):
    def test_equal_explicit_reciprocal(self):
        c=audit(*sample())
        self.assertEqual(c['reciprocal_key_equal'],2)
        self.assertEqual(c['explicit_to_implicit'],2)
        self.assertEqual(c['implicit_declared_smaller_than_visible'],1)
        self.assertEqual(c['implicit_declared_larger_than_visible'],1)
    def test_explicit_key_mismatch_does_not_invent_reciprocity(self):
        c=audit(*sample(reverse_key=59))
        self.assertEqual(c['reciprocal_key_equal'],0)
        self.assertEqual(c['reciprocal_key_different'],2)
    def test_implicit_flag_and_tail_fail_closed(self):
        with self.assertRaises(ValueError): audit(*sample(flag=1))
        iof,il=sample()
        with self.assertRaises(ValueError): audit(iof,il+b'\0')
    def test_distinguish_same_xy_and_different_xy(self):
        from reciprocal_locations import compare, unequal_pairs
        rows=[(94,2),(118,2),(0,32770)]
        refs=[(0,1,15),(0,2,9),(1,0,4096),(1,2,45)]
        pair=list(unequal_pairs(rows,refs))
        self.assertEqual(pair,[(4096,15)])
        self.assertEqual(compare(pair,{15:(1,2),4096:(1,2)})['same_xy'],1)
        self.assertEqual(compare(pair,{15:(1,2),4096:(1,3)})['same_xy'],0)
