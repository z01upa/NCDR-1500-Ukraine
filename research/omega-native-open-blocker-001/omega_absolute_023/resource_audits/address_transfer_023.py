"""Review-only transfer evidence: door -> pedestrian way -> driveway -> named road.
A pedestrian leg stays pedestrian. A join never proves a parking place or vehicle access.
"""
from collections import Counter
from contextlib import closing
from hashlib import sha256
import itertools,json,sqlite3,sys
from pathlib import Path
from address_topology_023 import scan,canon

def inspect_transfers(db, *, candidate_sink=None):
    """Requires TEMP tables from scan(db). Each actual OSM pedestrian way is
    walked in original ordinal order to first driveway on each side of a known
    entrance. Broken membership, duplicated node IDs and loops never create a transfer.
    No synthetic proximity search or look-through from one footway to the next.
    """
    db.executescript("""
    CREATE TEMP TABLE foot(fid INTEGER,n INTEGER,PRIMARY KEY(fid,n)) WITHOUT ROWID;
    INSERT OR IGNORE INTO foot SELECT f.id,e.n FROM entrances e JOIN refs r
      ON r.owner_kind='way' AND r.target_kind='node' AND r.target_id=e.n
      JOIN objects f ON f.kind='way' AND f.id=r.owner_id
      WHERE f.tags->>'$.highway' IN ('footway','path','steps','pedestrian')
      AND coalesce(f.tags->>'$.area','')!='yes' AND coalesce(f.tags->>'$.footway','') NOT IN ('sidewalk','crossing');
    CREATE TEMP TABLE transfers(ent INTEGER,fid INTEGER,stop INTEGER,
        PRIMARY KEY(ent,fid,stop)) WITHOUT ROWID;
    """)
    stats=Counter()
    for fid, in db.execute('SELECT DISTINCT fid FROM foot ORDER BY fid'):
        members=list(db.execute("""SELECT r.ordinal,r.target_id,n.id IS NOT NULL,
          EXISTS(SELECT 1 FROM arc WHERE a=r.target_id) FROM refs r LEFT JOIN objects n
          ON n.id=r.target_id AND n.kind='node' WHERE r.owner_kind='way' AND r.owner_id=?
          AND r.target_kind='node' ORDER BY r.ordinal""",(fid,)))
        nodes=[n for _,n,_,_ in members];known={n for n, in db.execute('SELECT n FROM foot WHERE fid=?',(fid,))}
        if any(not exists or i!=ordinal for i,(ordinal,n,exists,d) in enumerate(members)):
            stats['incomplete_footways_held']+=1;continue
        if len(set(nodes))!=len(nodes):stats['loop_or_revisit_footways_held']+=1;continue
        for i,(_,n,_,already_on_drive) in enumerate(members):
            if n not in known or already_on_drive:continue
            for direction in (-1,1):
                for j in range(i+direction,len(nodes) if direction==1 else -1,direction):
                    if members[j][3]:
                        db.execute('INSERT OR IGNORE INTO transfers VALUES(?,?,?)',(n,fid,nodes[j]));break
    db.executescript("""
    CREATE TEMP TABLE dcomponent(node INTEGER PRIMARY KEY,g INTEGER);
    CREATE INDEX temp.dcgrp ON dcomponent(g,node);
    CREATE TEMP TABLE dcontact(g INTEGER,n INTEGER,r INTEGER,PRIMARY KEY(g,n,r)) WITHOUT ROWID;
    """)
    for target, in db.execute('SELECT DISTINCT stop FROM transfers ORDER BY stop'):
        if db.execute('SELECT 1 FROM dcomponent WHERE node=?',(target,)).fetchone():continue
        db.execute("""WITH RECURSIVE walk(n) AS (SELECT ? UNION SELECT b FROM walk JOIN arc ON arc.a=walk.n)
            INSERT INTO dcomponent SELECT n,? FROM walk""",(target,target))
        db.execute("""INSERT INTO dcontact SELECT ?,c.n,c.r FROM dcomponent d JOIN conn c ON c.n=d.node
            WHERE d.g=?""",(target,target))
    db.executescript("""CREATE TEMP VIEW transfer_candidates AS SELECT DISTINCT e.kind AS owner,e.id AS id,
      e.n AS ent,f.fid AS footway,f.stop AS transfer,d.n AS junction,d.r AS road
      FROM entrances e JOIN transfers f ON f.ent=e.n JOIN dcomponent g ON g.node=f.stop JOIN dcontact d ON d.g=g.g""")
    n=lambda s:db.execute(s).fetchone()[0]
    stats.update({
        'pedestrian_ways_incident_to_known_address_entrance':n('SELECT count(DISTINCT fid) FROM foot'),
        'doorway_to_driveway_transfer_observations':n('SELECT count(*) FROM transfers'),
        'candidate_address_objects':n('SELECT count(*) FROM (SELECT DISTINCT owner,id FROM transfer_candidates)'),
        'addresses_with_multiple_door_transfer_rd_combinations':n('SELECT count(*) FROM (SELECT owner,id FROM transfer_candidates GROUP BY owner,id HAVING count(*)>1)'),
        'single_combination_address_objects':n('SELECT count(*) FROM (SELECT owner,id FROM transfer_candidates GROUP BY owner,id HAVING count(*)=1)'),
        'distinct_transfer_nodes_reaching_named_roads':n('SELECT count(DISTINCT transfer) FROM transfer_candidates'),
        'distinct_approach_footways_reaching_named_roads':n('SELECT count(DISTINCT footway) FROM transfer_candidates'),
        'distinct_numbered_building_ways_with_direct_driveway_geometry_contact_without_requiring_entrance':n("""SELECT count(DISTINCT c.id) FROM civic c JOIN refs r
          ON c.kind='way' AND c.bld AND r.owner_kind='way' AND r.owner_id=c.id AND r.target_kind='node'
          WHERE EXISTS(SELECT 1 FROM arc WHERE a=r.target_id)""")})
    h=sha256(); rows=0
    for row in db.execute('SELECT * FROM transfer_candidates ORDER BY 1,2,3,4,5,6,7'):
        rows+=1;h.update((canon(row)+'\n').encode())
        if candidate_sink is not None:candidate_sink(row)
    return dict(schema='omega023-address-transfer-review-v1',counts=dict(stats),candidate_rows=rows,
         private_candidate_ledger_sha256=h.hexdigest(),limits=['one exact connected pedestrian way, no proximity expansion',
         'shared vertices and private driveways are review hypotheses only','undirected topology; barriers, access and legality of stopping are unverified',
         'carriageway side, position and administrative proof are mandatory and not established'],real_s8_written=0)
def audit(path):
    with closing(sqlite3.connect(Path(path).resolve(strict=True).as_uri()+'?mode=ro',uri=True)) as c:
        pin=json.loads(c.execute("SELECT value FROM manifest WHERE key='receipt'").fetchone()[0])
        if pin.get('schema')!='omega023-osm-index/v1':raise ValueError('wrong index format')
        scan(c)
        return dict(inspect_transfers(c),source_sha256=pin['source_sha256'],index_sha256=pin['index_sha256'])
if __name__=='__main__':
    print(canon(audit(sys.argv[1])))
