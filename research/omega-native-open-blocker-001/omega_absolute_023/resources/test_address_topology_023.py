import sqlite3, unittest, json
from address_topology_023 import scan,access

def sample(missing=False,multi=False,pedestrian=False,relation=False,split=False,extra=False):
    c=sqlite3.connect(':memory:')
    c.executescript('CREATE TABLE objects(kind TEXT,id INTEGER,tags TEXT,PRIMARY KEY(kind,id));CREATE TABLE refs(owner_kind TEXT,owner_id INT,ordinal INT,target_kind TEXT,target_id INT,role TEXT,PRIMARY KEY(owner_kind,owner_id,ordinal));')
    def obj(kind,id,tags):
        c.execute('INSERT INTO objects VALUES(?,?,?)',(kind,id,json.dumps(tags)))
    def way(id,t,ns):
        obj('way',id,t)
        c.executemany('INSERT INTO refs VALUES(?,?,?,?,?,?)',[('way',id,i,'node',v,'') for i,v in enumerate(ns)])
    for i in range(1,11):
        if missing and i==3: continue
        obj('node',i,{'entrance':'main'} if i==2 else {'barrier':'gate'} if i==3 else {})
    building={'building':'yes','addr:housenumber':'11A','addr:street':'A','addr:city':'Q'}
    way(10,{} if relation else building,[5,2,6,5])
    if relation:
        obj('relation',100,dict(building,type='multipolygon'))
        c.execute("INSERT INTO refs VALUES('relation',100,0,'way',10,'outer')")
    way(11,{'highway':'footway'} if pedestrian else {'highway':'service','service':'driveway','access':'yes','motor_vehicle':'no'},[1,2,3,4])
    way(12,{'highway':'service','service':'driveway','access':'private'},[9 if split else 4,7])
    way(13,{'highway':'residential','name':'A'},[7,8])
    if multi:way(14,{'highway':'residential','name':'B'},[3,10])
    if extra:way(15,building,[5,2,6,5])
    return c
class Controls(unittest.TestCase):
    def test_interior_and_two_driveways(self):
        r=scan(sample()); c=r['counts']
        self.assertEqual(c['numbered_objects_linked_to_named_road_via_driveway'],1)
        self.assertEqual(c['entrances_touching_multidriveway_component'],1)
        self.assertEqual(c['such_components_with_any_barrier'],1)
        self.assertEqual(r['driveway_osm_access_observations'],{'explicit_no':1,'qualified':1})
        self.assertFalse(r['road_navigation_accepted']);self.assertEqual(r['real_s8_written'],0)
    def test_no_bridge_over_missing_ref(self):
        self.assertEqual(scan(sample(missing=True))['counts']['numbered_objects_linked_to_named_road_via_driveway'],0)
    def test_distinct_ids_no_geometric_snap(self):
        self.assertEqual(scan(sample(split=True))['counts']['numbered_objects_linked_to_named_road_via_driveway'],0)
    def test_pedestrian_path_not_driveway(self):
        self.assertEqual(scan(sample(pedestrian=True))['counts']['numbered_objects_linked_to_named_road_via_driveway'],0)
    def test_multiple_contact_candidates(self):
        self.assertEqual(scan(sample(multi=True))['counts']['numbered_objects_with_multiple_entrance_or_contacts'],1)
    def test_typed_outer_membership(self):
        self.assertEqual(scan(sample(relation=True))['counts']['entrance_link_numbered_multipolygon_outer'],1)
    def test_no_dedup_on_equal_labels(self):
        r=scan(sample(extra=True));self.assertEqual(r['counts']['numbered_objects_linked_to_named_road_via_driveway'],2)
        self.assertEqual(r['counts']['duplicate_exact_literal_city_street_number_groups'],1);self.assertEqual(r['number_forms'],{'suffix_preserved':2})
    def test_access(self):
        self.assertEqual(access({'access':'no','vehicle':'no','motor_vehicle':'yes'}),'explicit_yes')
        self.assertEqual(access({'access':'no','vehicle':'yes','motorcar':'no'}),'explicit_no')
        self.assertEqual(access({'access':'yes','motorcar:conditional':'no @ snow'}),'conditional_or_contextual')
        self.assertEqual(access({'highway':'residential'}),'no_explicit_rule')
