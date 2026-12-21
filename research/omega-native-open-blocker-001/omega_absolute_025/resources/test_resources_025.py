"""Independent OSM XML → disk → typed claims, profile boundary, no invented route target."""
import argparse, contextlib, hashlib, importlib.util,json,os,pathlib,sqlite3,sys,tempfile,unittest
import address_index as A
import resource_compiler as R
ROOT=pathlib.Path(os.environ['OMEGA025_REPO']) if os.environ.get('OMEGA025_REPO') else next(p for p in pathlib.Path(__file__).resolve().parents if (p/'research/omega-native-open-blocker-001').is_dir())
OLD=ROOT/'research/omega-native-open-blocker-001/omega_absolute_023/road/osm_index_023.py'
def load(path):
    s=importlib.util.spec_from_file_location('osm23_test',path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m

XML="""<osm version="0.6">
<node id="5" lon="35" lat="48"><tag k="place" v="town"/><tag k="name" v="Адресний Тест"/><tag k="name:uk" v="Адресний Тест"/><tag k="alt_name" v="Інший Тест"/></node>
<node id="1" lon="35.1" lat="48.1"><tag k="addr:city" v="Адресний Тест"/><tag k="addr:street" v="Тест’ярська вулиця"/><tag k="addr:housenumber" v="7А"/><tag k="addr:district" v="Північний"/><tag k="entrance" v="main"/></node>
<node id="2" lon="35.2" lat="48.2"><tag k="addr:city" v="Адресний Тест"/><tag k="addr:street" v="Тестʼярська вулиця"/><tag k="addr:housenumber" v="7А"/><tag k="addr:district" v="Південний"/></node>
<node id="3" lon="34" lat="47"><tag k="addr:city" v="Інше місто"/><tag k="addr:housenumber" v="7A"/></node>
<way id="1"><nd ref="1"/><nd ref="2"/><tag k="highway" v="residential"/><tag k="name" v="Тест’ярська вулиця"/></way>
<way id="7"><nd ref="1"/><nd ref="500"/><tag k="addr:street" v="Обрив"/><tag k="addr:housenumber" v="1"/></way>
</osm>"""
class TestCivic(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.d=pathlib.Path(self.temp.name)
        raw=XML.encode();(self.d/'source.osm').write_bytes(raw);self.pin=hashlib.sha256(raw).hexdigest()
        self.db=self.d/'source.sqlite';self.idx=self.d/'civic.sqlite'
        load(OLD).build_index(self.d/'source.osm',self.db,format='xml',expected_sha256=self.pin)
    def build(self,**kw):
        return A.build(self.db,self.idx,self.pin,**kw)
    def test_duplicates_alias_unicode(self):
        m=self.build()
        s=A.search(self.idx,city='  АДРЕСНИЙ   тест',street="тест'ярська вулиця",house='7а')
        self.assertEqual(s['total'],2);self.assertTrue(s['ambiguous'])
        q=A.search(self.idx,owner='північний',house='7А')
        self.assertEqual(q['items'][0]['source_id'],'node/1')
        self.assertEqual(q['items'][0]['status']['ENTRANCE_CONFIRMED'],'SOURCE_ENTRANCE_TAG_ONLY')
        self.assertFalse(q['items'][0]['route_target']);self.assertEqual(q['items'][0]['status']['VEHICLE_ACCESS'],'UNCONFIRMED')
        self.assertEqual(A.search(self.idx,city='інший тест',category='settlement')['total'],1)
        self.assertEqual(A.search(self.idx,street="Тест'яр",prefix=True,category='street')['total'],1)
        self.assertEqual(A.search(self.idx,street="Тест'ярська вулиця",house='7A')['total'],0)
        self.assertEqual(A.search(self.idx,street='Обрив')['items'][0]['status']['GEOMETRY_CONFIRMED'],'UNCONFIRMED')
    def test_wrong_edition_changed_rows_no_overwrite(self):
        with self.assertRaises(ValueError):A.build(self.db,self.idx,'0'*64)
        self.assertFalse(self.idx.exists());self.build()
        with self.assertRaises(FileExistsError):self.build()
        with contextlib.closing(sqlite3.connect(self.db)) as d:d.execute("UPDATE objects SET tags='{}' WHERE kind='node' AND id=1");d.commit()
        with self.assertRaises(ValueError):A.build(self.db,self.d/'other.sqlite',self.pin)
        with contextlib.closing(sqlite3.connect(self.idx)) as d:d.execute("DELETE FROM terms WHERE axis='street'");d.commit()
        with self.assertRaises(ValueError):A.verify(self.idx,self.pin)
    def test_scope_resource_and_independent_readback(self):
        bbox=[350000000,480000000,352000000,482000000]
        self.build(bbox_e7=bbox)
        self.assertEqual(A.search(self.idx,city='Інше місто')['total'],0)
        geo=self.d/'geom.sqlite';R.g.build(self.db,geo,profile='control',bbox=bbox)
        r=R.build(ROOT,geo,self.idx,self.d/'res')
        self.assertEqual(r['road_labels'],1);self.assertEqual(r['identical_way_street_records'],1)
        self.assertEqual(r['real_s8'],0);self.assertEqual(len(r['roles']),13)
        self.assertEqual(R.verify(ROOT,geo,self.idx,self.d/'res'),r)
        with self.assertRaises(ValueError):R.build(ROOT,geo,self.idx,self.d/'res')
        other=self.d/'other';A.build(self.db,other,self.pin)
        with self.assertRaises(ValueError):R.verify(ROOT,geo,other,self.d/'res')
        (self.d/'res/ZONE.CFG').write_text('placeholder')
        with self.assertRaises(ValueError):R.verify(ROOT,geo,self.idx,self.d/'res')
    def test_two_clean_identical_files(self):
        self.build();p=self.d/'index-b.sqlite';A.build(self.db,p,self.pin)
        self.assertEqual(self.idx.read_bytes(),p.read_bytes())
if __name__=='__main__':unittest.main()
