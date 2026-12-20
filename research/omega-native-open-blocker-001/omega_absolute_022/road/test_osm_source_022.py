import os, unittest
from pathlib import Path
from xml.etree import ElementTree as E
import osm_source_022 as m
from h26_policy_022 import relation
BASE=Path(os.environ["OMEGA021_BASE"])
def fixture(way=None,relations=(),numbers=(1,2,3),x="0.001"):
    xml=E.Element("osm",version="0.6")
    for n in numbers:E.SubElement(xml,"node",id=str(n),version="1",lat="0.0001",lon=x if n==2 else str(n*0.02))
    for ident,version,refs,tags in way or [(2,1,(1,2,3),{"highway":"service"})]:
        w=E.SubElement(xml,"way",id=str(ident),version=str(version))
        for n in refs:E.SubElement(w,"nd",ref=str(n))
        for k,v in tags.items():E.SubElement(w,"tag",k=k,v=v)
    for id,v,members,tags in relations:
        r=E.SubElement(xml,"relation",id=str(id),version=str(v))
        for k,i,role in members:E.SubElement(r,"member",type=k,ref=str(i),role=role)
        for k,value in tags.items():E.SubElement(r,"tag",k=k,v=value)
    return E.tostring(xml)
def parse(raw,**overrides):
    conf=dict(source_uri="urn:omega022:test",sha256=m.sha(raw),snapshot_utc=None,coverage="synthetic-control")
    return m.parse_snapshot(raw,{**conf,**overrides},base21=BASE)
class TestRoad(unittest.TestCase):
    def test_wrong_source_hash_refused(self):
        with self.assertRaises(ValueError):parse(fixture(),sha256="0"*64)
    def test_unknown_date_and_schema(self):
        for conf in ({"snapshot_utc":"2026-99-01T00:00:00Z"},{"coverage":"complete"},{"allow_drive":True},{"source_uri":"http://example.org"}):
            with self.subTest(conf=conf),self.assertRaises(ValueError):parse(fixture(),**conf)
    def test_stable_keys_not_identity_of_semantics(self):
        a=parse(fixture());b=parse(fixture(way=[(2,1,[1,2,3],{"highway":"service","access":"no","x-unclassified":"local"})]))
        d=m.diff_snapshots(a,b);self.assertEqual(d["same_version_different_content"],["way/2"])
        self.assertEqual(len(d["stable_unique_segment_keys"]),2);self.assertEqual(d["native_permissions"],0)
        self.assertEqual(set(b["summary"]["gap_counts"]) & {"ACCESS","UNCLASSIFIED_OR_NONROUTING"},{"ACCESS","UNCLASSIFIED_OR_NONROUTING"})
    def test_ordered_relation_members_not_reordered(self):
        ms=[("way",2,"from"),("way",4,"via"),("way",3,"via"),("way",5,"to")]
        a=parse(fixture(relations=[(7,1,ms,{"type":"restriction","restriction":"no_straight_on"})]))
        b=parse(fixture(relations=[(7,2,[ms[0],ms[2],ms[1],ms[3]],{"type":"restriction","restriction":"no_straight_on"})]))
        d=m.diff_snapshots(a,b);self.assertEqual(d["changed"]["relation/7"]["fields"],["members"])
        self.assertEqual(d["affected_policy_members"],["way/2","way/3","way/4","way/5"]);self.assertIn("ORDERED_VIA_WAY",b["summary"]["gap_counts"])
    def test_dangling_node_is_not_auto_created(self):
        a=parse(fixture(numbers=(1,3)));self.assertEqual(a["summary"]["complete_unique_geometry_segments"],0)
        self.assertNotIn("node/2",a["records"]);self.assertEqual(a["summary"]["unresolved_unique_source_references"],1)
    def test_coordinate_edit_invalidates_way_with_same_revision(self):
        a=parse(fixture());b=parse(fixture(x="0.001001"));d=m.diff_snapshots(a,b)
        self.assertEqual(d["affected_objects"],["node/2","way/2"]);self.assertEqual(len(d["changed_geometry_orientation_or_index"]),2)
        self.assertEqual(d["same_version_different_content"],["node/2"])
    def test_lexical_coordinate_variation_is_not_a_moved_node(self):
        a=parse(fixture());b=parse(fixture(x="0.0010000"));d=m.diff_snapshots(a,b)
        self.assertEqual(d["changed_geometry_orientation_or_index"],[]);self.assertNotIn("node/2",d["changed"]);self.assertNotEqual(a["summary"]["records_sha256"],b["summary"]["records_sha256"])
    def test_repeat_or_selfloop_never_auto_rebind(self):
        a=parse(fixture(way=[(2,1,[1,2,1,1],{"highway":"service"})]));d=m.diff_snapshots(a,a)
        self.assertEqual(d["stable_unique_segment_keys"],[]);self.assertEqual(len(d["nonunique_segment_occurrences_not_rebound"]),3)
    def test_orientation_is_not_sorted_away(self):
        a=parse(fixture());b=parse(fixture(way=[(2,2,[3,2,1],{"highway":"service"})]))
        d=m.diff_snapshots(a,b);self.assertEqual(len(d["stable_unique_segment_keys"]),2);self.assertEqual(len(d["changed_geometry_orientation_or_index"]),2);self.assertEqual(d["relative_asof"],"unknown")
    def test_role_shape_admissible_is_not_permission(self):
        tags={"type":"restriction","restriction":"only_left_turn"};ms=[("node",1,"via"),("way",2,"from"),("way",3,"to")]
        shape,codes=relation(tags,ms);self.assertEqual(shape,"POINT_DECLARED_ROLES_DIFFERENT_ORDER");self.assertEqual(codes,[])
        x=parse(fixture(relations=[(7,1,ms,tags)]));self.assertFalse(any(s["native_permission"] for s in x["segments"]))
    def test_future_element_after_claimed_date_refused(self):
        raw=fixture().replace(b'<node id="1"',b'<node timestamp="2024-04-20T03:00:00Z" id="1"')
        with self.assertRaises(ValueError):parse(raw,snapshot_utc="2024-04-20T02:59:59Z")
    def test_duplicate_source_record_and_tag_refused(self):
        with self.assertRaises(ValueError):parse(fixture(numbers=(1,1,2,3)))
        with self.assertRaises(ValueError):parse(fixture().replace(b'</way>',b'<tag k="highway" v="service"/></way>'))
if __name__=="__main__":unittest.main()
