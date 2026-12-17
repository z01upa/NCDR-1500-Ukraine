import unittest
from dataclasses import replace
from selected import build, audit, scale_slots
from fea_records import Feature


class Selection(unittest.TestCase):
    def setUp(self):
        self.grid = [(-20,-20,40,40,3,2)]*4
        self.scales = [[1,2,3,4],[5,6,7],[8,9],[10,11,12,13]]
        self.line = Feature(20,0,0,(1,2),2,b'Q'*35,((1,2),(-4,3),(19,7)))
        point = Feature(195,7,0,(0,0),2,b'P',((20,20),(20,20)))
        self.rows = [[('road',0,replace(self.line,mask=m))] for m in (10,5,2,8)]
        self.rows[2].append(('poi',4,point))

    def test_explicit(self):
        raw = build(self.grid,self.scales,self.rows)
        self.assertEqual(scale_slots.verify(raw),self.scales)
        a = audit(raw,True)
        self.assertEqual([r['records'] for r in a],[1,1,2,1])
        self.assertEqual([r['geometry'][0][1][0][4] for r in a],[10,5,2,8])
        self.assertEqual(a[2]['geometry'][1],[4,[[195,7,0,[0,0],2,'50',[(20,20),(20,20)]]]])
        self.assertEqual(a[3]['geometry'][0][1][0][-1],list(self.line.points))

    def test_reject(self):
        for entry in [('road',0,self.line),('x',1,self.line),('x',-1,self.line),
                      ('x',0,replace(self.line,mask=4)),('x',0,replace(self.line,mask=0))]:
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                build(self.grid,self.scales,self.rows[:2]+[self.rows[2]+[entry]]+self.rows[3:])
