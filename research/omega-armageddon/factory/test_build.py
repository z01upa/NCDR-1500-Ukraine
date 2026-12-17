from pathlib import Path
import sys
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent))
from build import ROOT, NAME, RECEIPT, run

class Factory(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            a,b = Path(tmp)/'a',Path(tmp)/'b'
            s = ROOT/'smoke.osm'
            self.assertEqual(run(s,a),run(s,b))
            self.assertEqual(run(s,a,True)['independent_logical_edges'],3)
            for name in NAME, RECEIPT:
                p = a/name
                raw = p.read_bytes()
                self.assertEqual(raw,(b/name).read_bytes())
                p.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
                with self.assertRaises(ValueError):
                    run(s,a,True)
                p.write_bytes(raw)
            x = Path(tmp)/'alternate.osm'
            x.write_bytes(s.read_bytes().replace(b'1.00011',b'1.00012'))
            with self.assertRaises(ValueError):
                run(x,a,True)
            with self.assertRaises(FileExistsError):
                run(s,a)

    def test_long_s4_opt_in_keeps_all_source_arms(self):
        import xml.etree.ElementTree as ET
        doc=ET.Element('osm',version='0.6')
        for n in range(1,10):
            ET.SubElement(doc,'node',id=str(n),lat='1.0',lon=f'1.{n:05d}')
        for i,(a,b) in enumerate([(1,j) for j in range(2,8)]+[(8,9)],100):
            way=ET.SubElement(doc,'way',id=str(i))
            for n in (a,b):
                ET.SubElement(way,'nd',ref=str(n))
            ET.SubElement(way,'tag',k='highway',v='residential')
        with tempfile.TemporaryDirectory() as root:
            root=Path(root)
            src=root/'source.osm'
            src.write_bytes(ET.tostring(doc))
            old,new=root/'old',root/'new'
            self.assertEqual(run(src,old)['independent_logical_edges'],1)
            self.assertEqual(run(src,new,lab_long_s4=True)['independent_logical_edges'],7)
            self.assertEqual(run(src,new,True,lab_long_s4=True)['independent_nodes'],9)
            with self.assertRaises(ValueError):
                run(src,new,True)

    def test_coincident_keys_keep_two_unrelated_edges(self):
        import xml.etree.ElementTree as ET
        doc=ET.Element('osm',version='0.6')
        xs=['1.000001','1.000002','1.000101','1.000102','1.0004','1.0005']
        for n,x in enumerate(xs,1):
            ET.SubElement(doc,'node',id=str(n),lat='1.0',lon=x)
        for i,(a,b) in enumerate(((1,3),(2,4),(5,6),(1,2)),100):
            way=ET.SubElement(doc,'way',id=str(i))
            for n in (a,b):
                ET.SubElement(way,'nd',ref=str(n))
            ET.SubElement(way,'tag',k='highway',v='residential')
        with tempfile.TemporaryDirectory() as root:
            root=Path(root)
            src=root/'source.osm'
            src.write_bytes(ET.tostring(doc))
            old,new=root/'old',root/'new'
            self.assertEqual(run(src,old,lab_long_s4=True)['independent_logical_edges'],1)
            opts=dict(lab_long_s4=True,lab_coincident_s0=True)
            r=run(src,new,**opts)
            self.assertEqual((r['independent_logical_edges'],r['independent_nodes']),(3,6))
            self.assertEqual(run(src,new,True,**opts),r)
            import json
            self.assertEqual(json.loads((new/RECEIPT).read_text())['source']['exclusions'],
                             {'zero_quantized_length':1})

if __name__=='__main__': unittest.main()
