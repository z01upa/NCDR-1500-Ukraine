import unittest
from classify import arm


class TestArm(unittest.TestCase):
    def test_positive_negative(self):
        for k, v in [('yes', 'consistent'), ('no', 'consistent'), ('-1','opposed'), (None,'unspecified')]:
            self.assertEqual(arm((1,2),2,k,True),v)
            self.assertEqual(arm((1,2),1,k,False),v)
        self.assertEqual(arm((1,2),1,'yes',True),'opposed')
        self.assertEqual(arm((1,2),2,'yes',False),'opposed')
        self.assertEqual(arm((1,2),2,'-1',False),'consistent')

    def test_invalid(self):
        for p in ((2,2),(3,4)):
            self.assertEqual(arm(p,2,'no',False),'invalid')
        self.assertEqual(arm((1,2),2,'reversible',False),'unspecified')
