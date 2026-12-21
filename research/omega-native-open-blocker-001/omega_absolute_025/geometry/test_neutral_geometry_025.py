import hashlib,json,os,sqlite3,tempfile,unittest,sys
from pathlib import Path
from contextlib import closing
from neutral_geometry_025 import build,verify,rebind,projection,ro,intersects
try:import osm_index_023 as osm
except ImportError:
    sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'omega_absolute_023/road'))
    import osm_index_023 as osm

XML='''<osm version="0.6"><node id="1" lon="1" lat="2"/><node id="2" lon="1.025" lat="2.03"/><node id="3" lon="1.028" lat="2.03"/><node id="4" lon="1.025" lat="2.03"><tag k="addr:housenumber" v="41"/></node><node id="9" lon="1.1" lat="2.1"/><way id="10"><nd ref="1"/><nd ref="2"/><nd ref="1"/><nd ref="2"/><tag k="highway" v="road"/><tag k="name" v="Ім’я"/></way><way id="11"><nd ref="4"/><nd ref="3"/><tag k="highway" v="service"/><tag k="layer" v="2"/></way><relation id="20"><member type="way" ref="10" role="from"/><member type="way" ref="99" role="via"/><member type="way" ref="11" role="to"/><tag k="type" v="restriction"/><tag k="restriction" v="no_left_turn"/></relation></osm>'''
class Test(unittest.TestCase):
 def setUp(self):
    self.td=tempfile.TemporaryDirectory();self.p=Path(self.td.name);self.num=0
 def tearDown(self):self.td.cleanup()
 def source(self,body):
    s=self.p/('data'+str(self.num)+'.osm'); db=s.with_suffix('.sqlite');self.num+=1
    s.write_text(body);osm.build_index(s,db,format='xml',expected_sha256=hashlib.sha256(s.read_bytes()).hexdigest());return db
 def test_layout_and_references(self):
    i=self.source(XML);a=self.p/'a';b=self.p/'b';c=self.p/'c'
    x=build(i,a);y=build(i,b,layout='B');z=build(i,c)
    self.assertEqual(a.read_bytes(),c.read_bytes());self.assertNotEqual(a.read_bytes(),b.read_bytes())
    self.assertEqual(x['geometry_sha256'],y['geometry_sha256']);self.assertEqual(x['counts']['issues'],0)
    with closing(ro(a)) as db:
        self.assertEqual(db.execute('select count(*) from points where x=10250000 and y=20300000').fetchone()[0],2)
        self.assertEqual(db.execute('select id,role,state from members where ordinal=1').fetchone(),(99,'via','MISSING_IN_SUPPLIED_SOURCE'))
        self.assertEqual(db.execute("select key from segments where way_id=10 order by ordinal").fetchall(),[('w10:n1>n2#1',),('w10:n2>n1#1',),('w10:n1>n2#2',)])
    self.assertEqual(x['native_permissions'],0)
 def test_fail_closed(self):
    i=self.source(XML.replace('<nd ref="4"/>','<nd ref="499"/>'));a=self.p/'a'
    x=build(i,a);self.assertEqual(x['counts']['segments'],3);self.assertEqual(x['counts']['issues'],1)
    with sqlite3.connect(a) as db:db.execute("delete from physical where key='w10:n1>n2#2'")
    with self.assertRaises(ValueError):verify(a)
 def test_incremental(self):
    i=self.source(XML);j=self.source(XML.replace('no_left_turn','only_right_turn').replace('v="41"','v="41b"'));k=self.source(XML.replace('1.028','1.029'))
    a=self.p/'a';b=self.p/'b';c=self.p/'c';x=build(i,a)
    self.assertEqual(projection(i),projection(j));self.assertNotEqual(projection(i),projection(k));y=rebind(j,a,b);z=build(j,c)
    self.assertEqual(x['geometry_sha256'],y['geometry_sha256']);self.assertNotEqual(x['source_sha256'],y['source_sha256']);self.assertEqual(y,z)
    with closing(ro(b)) as d1,closing(ro(c)) as d2:
        for t in ('meta','ways','policies','members','restrictions','segments','physical','issues'):
            self.assertEqual(sorted(d1.execute('select * from '+t)),sorted(d2.execute('select * from '+t)))
    with self.assertRaises(ValueError):rebind(k,a,self.p/'d')
    self.assertFalse((self.p/'d').exists())
 def test_crossing_rectangle(self):
    self.assertTrue(intersects(0,4,4,0,(1,1,3,3)));self.assertFalse(intersects(0,0,2,2,(0,3,1,4)))
    i=self.source(XML);a=self.p/'a';x=build(i,a,profile='window',bbox=[10090000,20100000,10110000,20140000]);self.assertEqual(x['counts']['ways'],1)
    self.assertEqual(x['member_states']['IN_SOURCE_OUTSIDE_GEOMETRY'],1)
if __name__=='__main__':unittest.main()
