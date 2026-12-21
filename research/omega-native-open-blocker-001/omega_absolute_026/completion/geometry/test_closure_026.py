import subprocess,os,tempfile,unittest
from pathlib import Path
from source_closure_026 import build,sha
from verify_closure_026 import verify
O=os.environ.get('OSMIUM','osmium')
class Bounded(unittest.TestCase):
    def test_recover_and_hold(self):
        with tempfile.TemporaryDirectory() as td:
            d=Path(td);nat=d/'a.opl';cut=d/'b.opl';out=d/'c.SOURCE_ONLY'
            lines='n1 x36 y50\nn2 x37 y50\nn3 x38 y50\nw1 Nn1,n2\nw2 Nn2,n3\nr4 Ttype=route,route=road Mw1@,w2@,w3@\nr5 Ttype=route,route=road Mr4@\n'.splitlines(True)
            nat.write_text(''.join(lines));cut.write_text(''.join(lines[i] for i in (0,1,3,5,6)))
            cfg=dict(national_sha=sha(nat),region_sha=sha(cut))
            res=build(nat,cut,out,O,**cfg);v=verify(out)
            self.assertEqual((v['roots'],v['closed'],v['missing'],v['recovered']),(1,0,{'w':1},{'n':1,'w':1}))
            self.assertEqual(res['skipped'],{'oversize_nested_or_empty':1})
            with self.assertRaises(ValueError):build(nat,cut,d/'a.SOURCE_ONLY',O,national_sha='0'*64,region_sha=sha(cut))
            with self.assertRaises(ValueError):build(nat,cut,d/'b.SOURCE_ONLY',O,max_nodes=1,**cfg)
            self.assertFalse((d/'b.SOURCE_ONLY').exists())
            (out/'restored.opl').write_text('n4 x39 y49\n')
            with self.assertRaises(ValueError):verify(out)
if __name__=='__main__':unittest.main()
