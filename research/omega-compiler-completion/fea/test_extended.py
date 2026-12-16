import unittest
from struct import unpack_from
from extended import build
from inner_audit import audit

class TestExtended(unittest.TestCase):
    def test_independent_geometry(self):
        d=build()
        self.assertEqual(d,build())
        rows=audit(d,geometry=True)
        self.assertEqual([r['records'] for r in rows],[12,13,13,13])
        self.assertTrue(all((r['empty'],r['raw'],r['packed'])==(2,1,3) for r in rows))
        for r in rows:
            l=r['level']; dx,dy=97+31*l,71+11*l
            gj=dict(r['geometry'])
            self.assertEqual(sorted(gj),[0,2,3,5])
            self.assertEqual(gj[0][0][-1],[(-692,-890),(-698,-897),(-700+dx+(2 if l<2 else 0),-892)])
            self.assertEqual(len(bytes.fromhex(gj[5][0][-2])),35)
            self.assertEqual(len(gj[3]),9)
            if l:self.assertEqual(gj[2][1][-1],[(-700+2*dx,-900)]*2)
        start=404; spans=[]; lens=[]
        for _ in rows:
            cells=[unpack_from('>IIH',d,start+j*10) for j in range(7)]
            for a,b in zip(cells,cells[1:]):spans.append(b[0]-a[0]);lens.append(a[1])
            start=cells[-1][0]
        self.assertEqual(unpack_from('>III',d,88),(4,max(lens),max(spans)))

    def test_wrong_record_count_rejected(self):
        d=bytearray(build());d[404+9]^=1
        with self.assertRaises(ValueError):audit(d,geometry=True)
