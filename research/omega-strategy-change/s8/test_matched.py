import unittest
from matched import classify
class Direction(unittest.TestCase):
    def test_reversal(self):
        edges=[dict(ends=[(False,i),(False,i+1)],flags=0) for i in range(2)]
        for base,reverse in [(12,True),(16,False)]:
            rows=[(0,0,1,(10<<16)|(4<<8)|12),(1,0,1,(base<<16)|(2<<8)|12)]
            self.assertEqual(list(classify(rows,edges,False)),[(0,reverse,True,True,(True,)*4,(1,1,0))])
