"""Exact-ID driveway/entrance network audit against the shared OMEGA 023 disk index.
Never assigns permissions, chooses a closest road, converts positions to S8, or emits addresses.
"""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import argparse, json, re, sqlite3
from urllib.parse import quote

def canon(v):
    return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':'))

def access(tags):
    # A statement about these tags, not a legal determination or default-access table.
    if any(k.endswith(':conditional') for k in tags): return 'conditional_or_contextual'
    if any(k.split(':')[-1] in ('forward','backward','lanes') for k in tags if k.split(':')[0] in ('access','vehicle','motor_vehicle','motorcar')): return 'conditional_or_contextual'
    for k in ('motorcar','motor_vehicle','vehicle','access'):
        if k in tags:
            v=tags[k]
            if v=='yes': return 'explicit_yes'
            if v=='no': return 'explicit_no'
            if v in ('private','customers','destination','delivery','permissive','permit','agricultural','forestry'):return 'qualified'
            return 'other_or_contextual'
    return 'no_explicit_rule'
def natural_num(v):
    return bool(re.fullmatch(r'[1-9][0-9]*',v))

def scan(db, *, candidate_sink=None):
    """Connection with objects(kind,id,tags,...) and ordered refs from stream_osm_023.
    Derived TEMP tables and SQLite recursion operate on disk, not a Python road graph.
    Call on a fresh connection. Caller is responsible for authenticating the source index.
    """
    db.execute('PRAGMA temp_store=FILE')
    db.execute('PRAGMA temp.cache_size=-8192')
    db.create_function('evidence_access',1,lambda t:access(json.loads(t)),deterministic=True)
    # Translate OSM keys, not human-readable labels, into connectivity.
    # Empty/blank values do not create an address, entrance or driveway.
    db.executescript("""
    CREATE TEMP TABLE civic(kind TEXT,id INTEGER,num TEXT,street TEXT,city TEXT,bld INTEGER,
      PRIMARY KEY(kind,id)) WITHOUT ROWID;
    INSERT INTO civic SELECT kind,id,trim(tags->>'$."addr:housenumber"'),
      trim(coalesce(tags->>'$."addr:street"','')),trim(coalesce(tags->>'$."addr:city"','')),
      coalesce(tags->>'$.building','') NOT IN ('','no') FROM objects
      WHERE trim(coalesce(tags->>'$."addr:housenumber"',''))!='';
    CREATE TEMP TABLE ent(id INTEGER PRIMARY KEY);
    INSERT INTO ent SELECT id FROM objects WHERE kind='node' AND coalesce(tags->>'$.entrance','') NOT IN ('','no');
    CREATE TEMP TABLE w(id INTEGER PRIMARY KEY, type TEXT, access TEXT);
    INSERT INTO w SELECT id, CASE WHEN tags->>'$.highway'='service' AND tags->>'$.service'='driveway' THEN 'drive'
      ELSE 'road' END,evidence_access(tags) FROM objects WHERE kind='way'
      AND ((tags->>'$.highway'='service' AND tags->>'$.service'='driveway') OR
      (tags->>'$.highway' IN ('motorway','trunk','primary','secondary','tertiary','residential',
       'unclassified','living_street','service','motorway_link','trunk_link','primary_link','secondary_link','tertiary_link')
       AND trim(coalesce(tags->>'$.name',''))!=''));
    CREATE TEMP TABLE wn(id INTEGER,node INTEGER,ord INTEGER,PRIMARY KEY(id,ord)) WITHOUT ROWID;
    INSERT INTO wn SELECT w.id,r.target_id,r.ordinal FROM w JOIN refs r ON r.owner_kind='way' AND r.owner_id=w.id
      AND r.target_kind='node' JOIN objects n ON n.kind='node' AND n.id=r.target_id;
    CREATE INDEX temp.wn_node ON wn(node,id);
    -- Do not draw an edge across a missing node (preserve original ordinal).
    CREATE TEMP TABLE arc(a INTEGER,b INTEGER,wid INTEGER,PRIMARY KEY(a,b,wid)) WITHOUT ROWID;
    INSERT OR IGNORE INTO arc SELECT p.node,q.node,p.id FROM w JOIN wn p ON w.id=p.id
      JOIN wn q ON q.id=p.id AND q.ord=p.ord+1 WHERE w.type='drive' AND p.node!=q.node;
    INSERT OR IGNORE INTO arc SELECT b,a,wid FROM arc;
    CREATE TEMP TABLE conn(n INTEGER,r INTEGER,PRIMARY KEY(n,r)) WITHOUT ROWID;
    INSERT OR IGNORE INTO conn SELECT node,w.id FROM w JOIN wn ON wn.id=w.id WHERE w.type='road'
      AND EXISTS(SELECT 1 FROM arc WHERE a=node);
    CREATE TEMP TABLE entrances(kind TEXT,id INTEGER,n INTEGER,method TEXT,PRIMARY KEY(kind,id,n,method)) WITHOUT ROWID;
    INSERT INTO entrances SELECT 'node',id,id,'numbered_entrance' FROM civic JOIN ent USING(id) WHERE kind='node';
    INSERT OR IGNORE INTO entrances SELECT 'way',c.id,e.id,'numbered_building_ring' FROM civic c
      JOIN refs r ON c.kind='way' AND c.bld=1 AND r.owner_kind='way' AND r.owner_id=c.id AND r.target_kind='node'
      JOIN ent e ON e.id=r.target_id;
    INSERT OR IGNORE INTO entrances SELECT 'relation',c.id,e.id,'numbered_multipolygon_outer' FROM civic c
      JOIN objects o ON c.kind='relation' AND c.bld=1 AND o.kind=c.kind AND o.id=c.id AND o.tags->>'$.type'='multipolygon'
      JOIN refs ow ON ow.owner_kind='relation' AND ow.owner_id=c.id AND ow.target_kind='way' AND ow.role='outer'
      JOIN refs nd ON nd.owner_kind='way' AND nd.owner_id=ow.target_id AND nd.target_kind='node' JOIN ent e ON e.id=nd.target_id;
    """)
    n=lambda s:db.execute(s).fetchone()[0]
    counts={
        'numbered_objects':n('SELECT count(*) FROM civic'),
        'numbered_nodes':n("SELECT count(*) FROM civic WHERE kind='node'"),
        'numbered_buildings':n('SELECT count(*) FROM civic WHERE bld'),
        'entrance_nodes':n('SELECT count(*) FROM ent'),
        'driveway_ways':n("SELECT count(*) FROM w WHERE type='drive'"),
        'named_candidate_road_ways':n("SELECT count(*) FROM w WHERE type='road'"),
        'numbered_objects_with_known_entrance':n('SELECT count(*) FROM (SELECT DISTINCT kind,id FROM entrances)'),
        'entrances_on_any_driveway_segment':n('SELECT count(*) FROM ent WHERE EXISTS(SELECT 1 FROM arc WHERE a=ent.id)'),
        'numbered_nodes_on_any_driveway_segment':n("SELECT count(*) FROM civic c WHERE c.kind='node' AND EXISTS(SELECT 1 FROM arc WHERE a=c.id)"),
    }
    counts.update({f'entrance_link_{k}':v for k,v in db.execute('SELECT method,count(*) FROM entrances GROUP BY method')})
    # Walk each driveway connected component once; only components with an entrance matter.
    # A contact is an ordered identity pair (road way, junction node), not a coordinate.
    # Components are undirected and topological ONLY: they intentionally do not assert
    # traversal direction, motor access, routability or ownership of a driveway by an address.
    db.executescript("""
    CREATE TEMP TABLE visited(n INTEGER PRIMARY KEY,grp INTEGER);
    CREATE INDEX temp.vis_grp ON visited(grp,n);
    CREATE TEMP TABLE grpcontact(grp INTEGER,n INTEGER,r INTEGER,PRIMARY KEY(grp,n,r)) WITHOUT ROWID;
    CREATE TEMP TABLE grpstats(grp INTEGER PRIMARY KEY,driveways INTEGER,barrier_nodes INTEGER,context_ways INTEGER);
    """)
    seeds=db.execute('SELECT id FROM ent WHERE EXISTS(SELECT 1 FROM arc WHERE a=ent.id) ORDER BY id')
    for seed, in seeds:
        if db.execute('SELECT 1 FROM visited WHERE n=?',(seed,)).fetchone(): continue
        db.execute("""WITH RECURSIVE walk(n) AS (SELECT ? UNION SELECT arc.b FROM walk JOIN arc ON a=walk.n)
                INSERT INTO visited SELECT n,? FROM walk""",(seed,seed))
        db.execute("""INSERT INTO grpcontact SELECT ?,v.n,c.r FROM visited v JOIN conn c ON c.n=v.n WHERE v.grp=?""",(seed,seed))
        db.execute("""INSERT INTO grpstats SELECT ?,count(DISTINCT a.wid),
         (SELECT count(*) FROM visited v JOIN objects o ON o.kind='node' AND o.id=v.n
          WHERE v.grp=? AND coalesce(o.tags->>'$.barrier','') NOT IN ('','no')),count(DISTINCT CASE
          WHEN w.access!='explicit_yes' THEN a.wid END)
          FROM visited v JOIN arc a ON a.a=v.n JOIN w ON w.id=a.wid WHERE v.grp=?""",(seed,seed,seed))

    counts.update({
        'entrances_connected_to_named_road':n('SELECT count(*) FROM ent e JOIN visited v ON v.n=e.id WHERE EXISTS(SELECT 1 FROM grpcontact g WHERE g.grp=v.grp)'),
        'entrances_touching_multidriveway_component':n('SELECT count(*) FROM ent e JOIN visited v ON v.n=e.id JOIN grpstats s ON v.grp=s.grp WHERE s.driveways>1'),
        'numbered_objects_linked_to_named_road_via_driveway':n('SELECT count(*) FROM (SELECT DISTINCT e.kind,e.id FROM entrances e JOIN visited v ON v.n=e.n JOIN grpcontact g ON g.grp=v.grp)'),
        'numbered_objects_with_multiple_entrance_or_contacts':n('SELECT count(*) FROM (SELECT kind,id FROM (SELECT DISTINCT e.kind,e.id,e.n entrance,g.r,g.n FROM entrances e JOIN visited v ON v.n=e.n JOIN grpcontact g ON g.grp=v.grp) GROUP BY kind,id HAVING count(*)>1)'),
        'driveway_components_with_entrance':n('SELECT count(*) FROM grpstats'),
        'such_components_with_any_barrier':n('SELECT count(*) FROM grpstats WHERE barrier_nodes>0'),
    })
    # Private review ledger: full typed identities, not a nearest or first result.
    # Canonical lazy digest proves cohort equivalence without publishing raw IDs.
    seen=sha256(); candidate_rows=0
    for row in db.execute("""SELECT DISTINCT e.kind,e.id,e.n,e.method,g.r,g.n,s.driveways,
           s.barrier_nodes,s.context_ways FROM entrances e JOIN visited v ON v.n=e.n
           JOIN grpcontact g ON v.grp=g.grp JOIN grpstats s ON s.grp=g.grp
           ORDER BY 1,2,3,4,5,6,7,8,9"""):
        raw=(canon(list(row))+"\n").encode()
        seen.update(raw); candidate_rows+=1
        if candidate_sink is not None: candidate_sink(row)
    grades={k:v for k,v in db.execute("SELECT access,count(*) FROM w WHERE type='drive' GROUP BY access")}
    labels=Counter()
    for h,num in db.execute('SELECT num,count(*) FROM civic GROUP BY num'):
        if natural_num(h):labels['plain_'+('odd' if int(h[-1])%2 else 'even')]+=num
        elif re.fullmatch(r'[1-9][0-9]*[^0-9\W_]+',h):labels['suffix_preserved']+=num
        else:labels['other_literal_preserved']+=num
    counts['duplicate_exact_literal_city_street_number_groups']=n("SELECT count(*) FROM (SELECT city,street,num FROM civic WHERE city!='' AND street!='' GROUP BY city,street,num HAVING count(*)>1)")
    return {'schema':'omega023-address-topology-v1','counts':counts,'number_forms':dict(labels),
      'driveway_osm_access_observations':grades,'incidence':'exact typed ID + contiguous ordinal; undirected topology, not permission',
      'not_evaluated':['network legal defaults','routing/turn legality','travel direction','administrative owner disambiguation','vehicle dimensions','grade-separated access','independent civic/vehicle survey','physical edge, carriageway side and position'],
      'candidate_rows':candidate_rows,'private_candidate_ledger_sha256':seen.hexdigest(),
      'real_s8_written':0,'road_navigation_accepted':False,'status':'BLOCKER 001 / NO_GO'}

def audit_index(index_path, *, candidate_sink=None):
    path=Path(index_path).resolve(strict=True)
    with sqlite3.connect('file:'+quote(str(path),safe='/')+'?mode=ro',uri=True) as db:
        receipt=json.loads(db.execute("SELECT value FROM manifest WHERE key='receipt'").fetchone()[0])
        if receipt.get('schema')!='omega023-osm-index/v1' or not re.fullmatch(r'[0-9a-f]{64}',receipt.get('source_sha256','')):
            raise ValueError('require identified OMEGA 023 source index')
        return dict(scan(db,candidate_sink=candidate_sink),source_sha256=receipt['source_sha256'],index_sha256=receipt['index_sha256'])
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('sqlite_index')
    print(canon(audit_index(p.parse_args().sqlite_index)))
