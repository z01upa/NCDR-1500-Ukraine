"""Independent controls: a changed referenced node must break a matched way-geometry witness."""
import hashlib,json,sys,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"road"))
from osm_index_023 import build_index
from geometry_tag_delta_023 import compare_indices

def make(base,name,lat,tag,nodes):
    s=f'<osm version="0.6"><node id="1" lon="1" lat="1"/><node id="2" lon="2" lat="{lat}"/><way id="7">'
    s+=''.join(f'<nd ref="{x}"/>' for x in nodes)+f'<tag k="oneway" v="{tag}"/></way></osm>'
    f=base/(name+".osm");f.write_bytes(s.encode());h=hashlib.sha256(s.encode()).hexdigest();p=base/(name+".db")
    build_index(f,p,format="xml",expected_sha256=h);return p,h
class SourceGeometryDelta(unittest.TestCase):
    def test_sufficient_and_counterexamples(self):
        with tempfile.TemporaryDirectory() as temp:
            d=Path(temp);a,ha=make(d,"a",2,"yes",[1,2])
            for name,lat,via,expect in [("same",2,[1,2],"SAME_IDENTITY_AND_GEOMETRY"),("moved",3,[1,2],"CHANGED_OR_UNPROVEN"),("reversed",2,[2,1],"CHANGED_OR_UNPROVEN")]:
                b,hb=make(d,name,lat,"no",via);r=compare_indices(a,b,expected_left=ha,expected_right=hb)
                self.assertEqual(r["counts"]["way:"+expect+":different_values"],1)
                self.assertEqual(r["tag_keys_with_different_values_on_same_geometry"].get("oneway",0),int(name=="same"))
                self.assertFalse(r["chronology_asserted"])
    def test_missing_anchor_and_wrong_source(self):
        with tempfile.TemporaryDirectory() as temp:
            d=Path(temp);a,ha=make(d,"a",2,"yes",[1,9]);b,hb=make(d,"b",2,"no",[1,9])
            r=compare_indices(a,b,expected_left=ha,expected_right=hb)
            self.assertEqual(r["counts"]["way:INCOMPLETE:different_values"],1)
            with self.assertRaisesRegex(ValueError,"unexpected source receipt"):
                compare_indices(a,b,expected_left=hb,expected_right=ha)
if __name__=="__main__":unittest.main()

