from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from road_ir_mf6 import compile_graph, query_db, wire, transport
from road_ir_readback_mf6 import audit


def xml(nodes, ways, rels):
    return (("<osm version=\"0.6\">\n"+"".join(nodes+ways+rels)+"</osm>\n").encode("ascii"))


def n(i,x,y,content=""):
    return f'<node id="{i}" version="12" lon="{x}" lat="{y}">{content}</node>\n'


def w(i, nodes, val=None, kind="residential", extra=""):
    return (f'<way id="{i}" version="4">'+"".join(f'<nd ref="{x}" />' for x in nodes)
           +f'<tag k="highway" v="{kind}"/>'
           +('' if val is None else f'<tag k="oneway" v="{val}"/>')+extra+"</way>\n")


def r(i, members, val="no_right_turn", extra=""):
    return (f'<relation id="{i}" version="3">'+"".join(
          f'<member type="{t}" ref="{j}" role="{role}"/>'
          for t,j,role in members)
          +f'<tag k="type" v="restriction"/><tag k="restriction" v="{val}"/>'+extra+"</relation>\n")


def fixture(reverse=False):
    # Invented geometry in a Kryvyi Rih latitude/LON test window. These are NOT local streets.
    a=[n(1,33.3905,47.9105),n(2,33.3908,47.9111),n(3,33.3911,47.91123),
       n(4,33.3917,47.9115),n(5,33.3921,47.9118),
       n(6,33.3908,47.9111),  # crossing coordinate, NOT the same source node
       n(7,33.3915,47.9101),n(8,33.3922,47.91012),n(9,33.3916,47.9112),
       n(10,33.393,47.912),n(11,33.3930001,47.9120002),
       n(12,33.4001,47.9100),n(13,33.3906,47.9107),
       n(14,33.3918,47.9116),n(15,33.3919,47.9117)]
    b=[w(11,[1,2],"yes"),w(12,[2,3,4],"no"),w(13,[4,5],"yes"),
       w(14,[6,7]),w(15,[7,8],extra='<tag k="access" v="no"/>'),
       w(16,[2,9,4,2]),w(17,[10,11]),w(18,[2,99999]),w(19,[2,9],kind="footway"),
       w(20,[1,2,4],"yes"),w(21,[2,13],"yes"),w(22,[5,12]),
       w(23,[4,14],"yes"),w(24,[14,15],"yes"),w(25,[15,5],"yes")]
    c=[r(101,[("way",11,"from"),("node",2,"via"),("way",12,"to")]),
       r(102,[("way",11,"from"),("way",12,"via"),("way",13,"to")]),
       r(103,[("way",11,"from"),("node",2,"via"),("way",14,"to")]),
       r(104,[("way",11,"from"),("way",16,"via"),("way",13,"to")]),
       r(105,[("way",14,"from"),("node",7,"via"),("way",15,"to")]),
       r(106,[("way",20,"from"),("node",2,"via"),("way",21,"to")]),
       r(107,[("way",11,"from"),("node",2,"via"),("way",12,"to")],extra='<tag k="except" v="hgv"/>'),
       r(108,[("way",11,"from"),("way",12,"via"),("way",23,"via"),("way",24,"via"),("way",25,"to")]),
       r(109,[("way",12,"from"),("node",3,"via"),("way",12,"to")],"no_u_turn"),
       r(110,[("way",11,"from"),("way",12,"to")])]
    if reverse:
        a,b,c=a[::-1],b[::-1],c[::-1]
    return xml(a,b,c)


class TestRoadIR(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir=Path(self.tmp.name)
        self.raw=fixture()
        self.source=self.dir/"local.osm"
        self.source.write_bytes(self.raw)
        self.destination=self.dir/"first.NON_DRIVABLE"
        self.result=compile_graph(self.source,self.destination,sha256(self.raw).hexdigest())

    def fetch(self,query,params=()):
        with closing(query_db(self.destination/"ROAD-IR.NON_DRIVABLE.sqlite")) as db:
            return db.execute(query,params).fetchall()

    def turn(self,r):
        state,scope,possible,steps=self.fetch("SELECT state,scope,compatible,steps FROM decision WHERE r=?",(r,))[0]
        return state,scope,possible,json.loads(steps)

    def test_01_independent_reader_verifies_source(self):
        out=audit(self.destination,self.source)
        self.assertEqual(out["readback"]["nodes"],15)
        self.assertEqual(out["readback"]["resolved_topological_witnesses"]["via_way"],2)
        self.assertNotIn("mp0_binding",out)

    def test_02_node_id_is_not_coordinate_identity(self):
        p=self.fetch("SELECT DISTINCT n FROM port WHERE w in (11,14) ORDER BY n")
        self.assertEqual(p,[(1,),(2,),(6,),(7,)])
        self.assertEqual(self.turn(103)[:3],("no_contiguous_source_path","generic_source_tag",0))

    def test_03_retained_order_in_via_way(self):
        self.assertEqual(self.turn(102)[3],[[11,0,1,1,2],[12,0,1,2,3],[12,1,1,3,4],[13,0,1,4,5]])

    def test_04_multi_via_way_order(self):
        self.assertEqual([x[0] for x in self.turn(108)[3]],[11,12,12,23,24,25])

    def test_05_repeated_closed_via_is_unresolved(self):
        self.assertEqual(self.turn(104)[0],"bounded_search_or_repeated_via_held")

    def test_06_explicit_access_conflict_never_emits_path(self):
        self.assertEqual(self.turn(105),( "explicit_source_direction_or_access_conflict","generic_source_tag",0,[]))

    def test_07_explicit_oneway_filters_only_local_orientation(self):
        t=self.turn(106)
        self.assertEqual(t[0],"unique_by_explicit_rejection")
        self.assertEqual(t[3],[[20,0,1,1,2],[21,0,1,2,13]])

    def test_08_mode_exception_does_not_promote_access(self):
        self.assertEqual(self.turn(107)[1],"conditional_or_exception_held")
        self.assertFalse(self.result["legal_or_current_access_proven"])

    def test_09_same_way_u_turn_holds_two_arms(self):
        self.assertEqual(self.turn(109),("ambiguous_source_occurrences","generic_source_tag",2,[]))

    def test_10_missing_via_not_guessed_from_coordinate(self):
        self.assertEqual(self.turn(110)[0],"unsupported_relation_roles")

    def test_11_no_silent_drop_missing_endpoint(self):
        self.assertEqual(
            self.fetch("SELECT w,geometry FROM e WHERE w IN (17,18,19) ORDER BY w"),
            [(17,"collapsed_on_1e5_grid"),(18,"missing_endpoints"),(19,"class_not_admitted")])

    def test_12_snapshot_order_does_not_change_geometry_digest(self):
        source=self.dir/"reordered.osm"
        source.write_bytes(fixture(reverse=True))
        b=compile_graph(source,self.dir/"second.NON_DRIVABLE",sha256(source.read_bytes()).hexdigest())
        for k in ("e","port","seq","decision"):
            self.assertEqual(self.result["tables"][k],b["tables"][k],k)

    def test_13_two_builds_byte_identical_in_one_sqlite_version(self):
        b=compile_graph(self.source,self.dir/"repeat.NON_DRIVABLE",sha256(self.raw).hexdigest())
        self.assertEqual(self.result,b)

    def test_14_bad_checksum_withdraws_output(self):
        path=self.dir/"wrong.NON_DRIVABLE"
        with self.assertRaisesRegex(ValueError,"SHA-256"):
            compile_graph(self.source,path,"0"*64)
        self.assertFalse(path.exists())
        self.assertFalse(any(x.name.startswith(".road-ir-staging") for x in self.dir.iterdir()))

    def test_15_declared_region_cuts_whole_occurrence(self):
        path=self.dir/"window.NON_DRIVABLE"
        res=compile_graph(self.source,path,sha256(self.raw).hexdigest(),
                          [333890000,479100000,333980000,479130000])
        self.assertEqual(res["geometry_counts"]["outside_two_endpoint_window"],1)
        self.assertEqual(audit(path,self.source)["readback"]["edge_counts"],res["geometry_counts"])

    def test_16_existing_index_not_overwritten(self):
        with self.assertRaisesRegex(ValueError,"never replace"):
            compile_graph(self.source,self.destination,sha256(self.raw).hexdigest())

    def test_17_invalid_window_rejected(self):
        with self.assertRaisesRegex(ValueError,"invalid window"):
            compile_graph(self.source,self.dir/"wrong.NON_DRIVABLE",sha256(self.raw).hexdigest(),[0,0,-1,-1])

    def test_18_suspicious_source_declarations_rejected(self):
        source=self.dir/"bad.osm"
        bad=b'<!DOCTYPE osm [<!ENTITY b "text">]>'+self.raw
        source.write_bytes(bad)
        with self.assertRaisesRegex(ValueError,"DTD/entity"):
            compile_graph(source,self.dir/"bad.NON_DRIVABLE",sha256(bad).hexdigest())

    def test_19_duplicate_node_does_not_shadow_identity(self):
        source=self.dir/"dupe.osm"
        b=xml([n(1,33,47),n(1,33,48)],[],[])
        source.write_bytes(b)
        with self.assertRaises(sqlite3.IntegrityError):
            compile_graph(source,self.dir/"dupe.NON_DRIVABLE",sha256(b).hexdigest())

    def test_20_exact_integer_rounding(self):
        self.assertEqual(tuple(map(wire,(-250,-150,-149,-50,50,149,150,250))),
                         (-2,-2,-1,0,0,1,2,2))

    def test_21_only_evidence_of_explicit_tags(self):
        self.assertEqual(transport({"highway":"motorway"})[2],"?")
        self.assertEqual(transport({"oneway":"yes","oneway:conditional":"no @ (sun)","highway":"residential"})[2],"?")
        self.assertEqual(transport({"oneway:motorcar":"-1","oneway":"yes","highway":"residential"})[2],"-")

    def test_22_wrong_sqlite_bytes_rejected(self):
        p=self.destination/"ROAD-IR.NON_DRIVABLE.sqlite"
        with p.open("ab") as f:
            f.write(b"wrong")
        with self.assertRaisesRegex(ValueError,"database file digest"):
            audit(self.destination,self.source)

    def test_23_oversized_file_rejected_with_no_output(self):
        p=self.dir/"oversize.NON_DRIVABLE"
        with self.assertRaisesRegex(ValueError,"extent exceeds"):
            compile_graph(self.source,p,sha256(self.raw).hexdigest(),max_bytes=3)
        self.assertFalse(p.exists())

    def test_24_scope_not_claimed_current_car_use(self):
        self.assertTrue(self.result["offline_only"])
        self.assertFalse(self.result["company_native_vehicle_encoding_proven"])
        self.assertFalse(self.result["native_route_or_iso_created"])


if __name__=="__main__":
    unittest.main()
