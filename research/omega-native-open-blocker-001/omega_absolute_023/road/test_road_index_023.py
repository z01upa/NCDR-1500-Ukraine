import hashlib, json, sqlite3, tempfile, unittest
from pathlib import Path
from osm_index_023 import build_index
from road_semantics_023 import access,way_policy,restriction
FIX=['<node id="1" lon="1.0000001" lat="2" version="3" timestamp="2020-01-01T00:00:00Z"/>',
     '<node id="2" lon="1.0000001" lat="2"/>',
     '<way id="1"><nd ref="1"/><nd ref="2"/><tag k="name" v="a"/><tag k="vehicle" v="yes"/></way>',
     '<relation id="1"><member type="way" ref="1" role="to"/><member type="node" ref="2" role="via"/><member type="way" ref="3" role="from"/><tag k="type" v="restriction"/><tag k="restriction" v="only_left_turn"/></relation>']
def xml(entries):return ('<osm version="0.6">'+''.join(entries)+'</osm>').encode()
class Index(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=Path(self.temp.name)
    def go(self,data,dst="db",chunk=31,fmt="xml",sha=None):
        p=self.root/"untyped";p.write_bytes(data)
        return build_index(p,self.root/dst,expected_sha256=sha or hashlib.sha256(data).hexdigest(),format=fmt,chunk_size=chunk)
    def test_reordering_changes_only_raw_identity(self):
        a=self.go(xml(FIX));b=self.go(xml(FIX[::-1]),"b",1)
        self.assertNotEqual(a['source_sha256'],b['source_sha256']);self.assertEqual(a['index_sha256'],b['index_sha256'])
        self.assertEqual(a['missing_refs'],1);self.assertEqual(a['incomplete_restriction_relations'],1)
        with sqlite3.connect(self.root/"db") as c:
            self.assertEqual(c.execute("select count(*) from objects where id=1").fetchone()[0],3)
            self.assertEqual(c.execute("select lon_e7 from objects where kind='node' and id=1").fetchone()[0],10000001)
            self.assertEqual([x[0] for x in c.execute("select role from refs where owner_kind='relation' order by ordinal")],["to","via","from"])
    def test_tags_vs_order_vs_metadata(self):
        a=self.go(xml(FIX));t=self.go(xml(FIX).replace(b'vehicle',b'motor_vehicle'),"tags")
        self.assertEqual(a['geometry_sha256'],t['geometry_sha256']);self.assertNotEqual(a['semantics_sha256'],t['semantics_sha256'])
        o=self.go(xml(FIX).replace(b'<nd ref="1"/><nd ref="2"/>',b'<nd ref="2"/><nd ref="1"/>'),"ordered")
        self.assertNotEqual(a['membership_sha256'],o['membership_sha256'])
        v=self.go(xml(FIX).replace(b'version="3"',b'version="4"'),"version");self.assertNotEqual(a['metadata_sha256'],v['metadata_sha256'])
    def test_fail_closed(self):
        for bad in [xml(FIX)[:-1],xml(FIX+FIX[:1]),xml(FIX).replace(b'1.0000001',b'1.00000011'),
                    xml(['<node id="1" lat="0" lon="0"><tag k="x" v="1"/><tag k="x" v="2"/></node>']),
                    b'<!DOCTYPE osm><osm version="0.6"/>',xml([])]:
            with self.assertRaises(Exception):self.go(bad)
            self.assertFalse((self.root/"db").exists())
        with self.assertRaises(ValueError):self.go(xml(FIX),sha="0"*64)
        self.go(xml(FIX))
        with self.assertRaises(FileExistsError):self.go(xml(FIX))
    def test_pbf_actual_cross_parser(self):
        import osmium
        src=self.root/"src.osm";src.write_bytes(xml(FIX))
        out=self.root/"test.osm.pbf"
        with osmium.SimpleWriter(str(out)) as w:
            for o in osmium.FileProcessor(str(src)):w.add(o)
        a=self.go(xml(FIX));b=self.go(out.read_bytes(),"pbf",3,"pbf")
        self.assertEqual(a['index_sha256'],b['index_sha256']);self.assertEqual(a["references"],b["references"])
        with self.assertRaises(Exception):self.go(out.read_bytes()[:-13],"bad",35,"pbf")
        self.assertFalse((self.root/"bad").exists())
    def test_no_inferred_permission(self):
        self.assertEqual(access({"access":"no","vehicle":"yes"}),("vehicle","EXPLICIT_ALLOW"))
        self.assertEqual(access({"access":"yes","motor_vehicle":"destination"})[1],"RESTRICTED_OR_UNRESOLVED")
        p=way_policy({"vehicle":"yes","oneway":"-1","access:conditional":"no @ (school_hours)","maxheight":"3.5"})
        self.assertEqual(p["source_direction"],"REVERSE");self.assertIn("VEHICLE_PARAMETERS",p["unresolved"])
        self.assertIn("CONDITIONAL",p["unresolved"]);self.assertEqual(p["permission"],"WITHHELD")
        self.assertEqual(way_policy({})["source_access_claim"],"UNKNOWN_NO_DEFAULT_PROFILE")
    def test_roles_not_wire_order_via_way_order_retained(self):
        t=dict(type="restriction",restriction="no_left_turn")
        rs=[("way",1,"from"),("node",2,"via"),("way",3,"to")]
        self.assertEqual(restriction(t,rs[::-1]),("POINT_DECLARED_ROLES_DIFFERENT_ORDER",[]))
        self.assertIn("REQUIRES_ORDERED_HISTORY",restriction(t,[("way",1,"from"),("way",5,"via"),("way",4,"via"),("way",2,"to")])[1])
if __name__=="__main__":unittest.main()

