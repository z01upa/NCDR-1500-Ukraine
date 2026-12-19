import tempfile
import unittest
from pathlib import Path
import xml.etree.ElementTree as ET

from osm_pbf_sparse_007 import bits, digest, owner, run


class SparseExtractTests(unittest.TestCase):
    def test_closed_focus_boxes_and_masks(self):
        boxes={"a":(0,0,5,8),"b":(5,0,9,4)}
        self.assertEqual(owner(5,0,boxes),["a","b"])
        self.assertEqual(owner(5,8,boxes),["a"])
        self.assertEqual(owner(10,1,boxes),[])
        self.assertEqual(bits([6,7,8],{6:3,8:4}),7)

    def test_preserves_complete_way_and_rejects_missing_node(self):
        import osmium
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            x=root/"sample.osm"
            x.write_text("""<osm version="0.6">
  <node id="1" lat="47.14" lon="33.15"/>
  <node id="2" lat="47.16" lon="33.17"/>
  <node id="3" lat="47.25" lon="33.22"/>
  <way id="4"><nd ref="1"/><nd ref="2"/><nd ref="3"/><tag k="highway" v="residential"/></way>
  </osm>""")
            p=root/"sample.pbf"
            with osmium.SimpleWriter(p) as w:
                for item in osmium.FileProcessor(x):
                    w.add(item)
            b={"r":(331000000,471000000,332000000,472000000)}
            r=run(p,digest(p),b,root/"a")
            self.assertEqual(r["regions"]["r"]["roads"],1)
            self.assertEqual(r["regions"]["r"]["nodes"],3)
            got=ET.parse(root/"a/r.roads.osm").getroot()
            self.assertEqual([v.get("ref") for v in got.findall("way/nd")],["1","2","3"])
            self.assertEqual(got.find("node[@id='3']").get("lat"),"47.2500000")
            with self.assertRaisesRegex(ValueError,"wrong national PBF"):
                run(p,"0"*64,b,root/"wrong")
            p2=root/"missing.pbf"
            with osmium.SimpleWriter(p2) as w:
                for item in osmium.FileProcessor(x):
                    if not item.is_node() or item.id!=3:
                        w.add(item)
            with self.assertRaisesRegex(ValueError,"missing complete-way"):
                run(p2,digest(p2),b,root/"missing")
