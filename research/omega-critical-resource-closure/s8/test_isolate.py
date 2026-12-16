"""Arithmetic controls, not address payloads or a writer."""
import unittest
from isolate import classify

class Controls(unittest.TestCase):
    def test_continuity(self):
        edges=[dict(ends=[(0,1),(0,2)]),dict(ends=[(0,2),(0,3)])]
        rows=[(0,0,1,(100<<16)|0x40c),(1,0,1,(102<<16)|0x60c)]
        self.assertEqual(list(classify(rows,edges,False))[0][0],(True,)*4)
        extra=edges+[dict(ends=[(0,2),(1,4)])]
        self.assertFalse(list(classify(rows,extra,False))[0][0][0])
        self.assertFalse(list(classify(rows+[(0,0,2,rows[0][-1])],edges,False))[0][0][1])
        self.assertFalse(list(classify([rows[0],(1,0,1,(106<<16)|0x60c)],edges,False)))
    def test_mirror(self):
        edges=[dict(ends=[(0,2),(0,1)]),dict(ends=[(0,2),(0,3)])]
        rows=[(0,0,1,(100<<16)|0x40c),(1,0,1,(102<<16)|0xfac3)]
        self.assertEqual(list(classify(rows,edges,True))[0][0],(True,)*4)
        self.assertFalse(list(classify(rows,edges,False)))
if __name__=="__main__":unittest.main()
