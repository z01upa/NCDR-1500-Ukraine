"""OMEGA 025. Build a neutral geometry bundle from an O23 OSM index, never an OEM MP0."""
import argparse, collections, hashlib, itertools, json, math, os, re, sqlite3, tempfile
from contextlib import closing
from pathlib import Path

# Civil geography inspection rectangles (inclusive lon/lat E7); not administrative boundaries.
PROFILES = {
    'kharkiv': [(361400000,499200000,363700000,500800000)],
    'pisochyn': [(360500000,499100000,361400000,499950000)],
    'dnipro': [(348800000,483500000,352000000,485500000)],
    'kryvyi-rih': [(332800000,478400000,335400000,481500000)],
}
# Disjoint urban windows, NOT a routable corridor or the entire intercity area.
PROFILES['multiregion-windows'] = [r for v in PROFILES.values() for r in v]
def js(v):
    return json.dumps(v,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False)
def ro(path):
    return sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)
def digest(db,sql):
    h=hashlib.sha256()
    for r in db.execute(sql): h.update(js(r).encode('utf-8')+b'\n')
    return h.hexdigest()
def mm(ax,ay,bx,by):
    """Spherical great-circle diagnostic mm, not ellipsoidal, OEM units or road cost."""
    k=math.pi/1_800_000_000
    a=math.sin((by-ay)*k/2)**2+math.cos(ay*k)*math.cos(by*k)*math.sin((bx-ax)*k/2)**2
    return round(12_742_017_600*math.asin(math.sqrt(min(1,max(0,a)))))
def intersects(ax,ay,bx,by,r):
    x0,y0,x1,y1=r
    if max(ax,bx)<x0 or min(ax,bx)>x1 or max(ay,by)<y0 or min(ay,by)>y1: return False
    vals=[(bx-ax)*(cy-ay)-(by-ay)*(cx-ax) for cx,cy in ((x0,y0),(x0,y1),(x1,y1),(x1,y0))]
    return min(vals)<=0<=max(vals)
def boxes_for(profile,bbox):
    boxes=[bbox] if bbox is not None else PROFILES.get(profile)
    if boxes is None and profile not in ('all','h26','kosmichna'): raise ValueError('unknown profile; provide an explicit bbox')
    for b in boxes or []:
        if len(b)!=4 or any(type(v) is not int for v in b) or not (-1800000000<=b[0]<b[2]<=1800000000 and -900000000<=b[1]<b[3]<=900000000): raise ValueError('invalid E7 bbox')
    return boxes
SCHEMA="""
PRAGMA foreign_keys=ON;
PRAGMA temp_store=FILE;
PRAGMA cache_size=-12000;
CREATE TABLE meta(k TEXT PRIMARY KEY,v TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE ways(id INTEGER PRIMARY KEY,name TEXT NOT NULL,tags TEXT NOT NULL);
CREATE TABLE points(id INTEGER PRIMARY KEY,x INTEGER NOT NULL,y INTEGER NOT NULL);
CREATE TABLE segments(key TEXT PRIMARY KEY,way_id INTEGER NOT NULL REFERENCES ways,ordinal INTEGER NOT NULL,a INTEGER REFERENCES points,b INTEGER REFERENCES points,ax INTEGER,ay INTEGER,bx INTEGER,by INTEGER,length_mm INTEGER NOT NULL,UNIQUE(way_id,ordinal)) WITHOUT ROWID;
CREATE TABLE parcels(id INTEGER PRIMARY KEY,x INTEGER,y INTEGER,UNIQUE(x,y));
CREATE TABLE physical(parcel INTEGER REFERENCES parcels,slot INTEGER,key TEXT REFERENCES segments,copy INTEGER CHECK(copy IN (0,1)),PRIMARY KEY(parcel,slot),UNIQUE(parcel,key)) WITHOUT ROWID;
CREATE TABLE issues(kind TEXT,object_id INTEGER,reason TEXT,detail TEXT,PRIMARY KEY(kind,object_id,reason)) WITHOUT ROWID;
CREATE TABLE restrictions(id INTEGER PRIMARY KEY,tags TEXT NOT NULL);
CREATE TABLE members(relation_id INTEGER REFERENCES restrictions,ordinal INTEGER,kind TEXT,id INTEGER,role TEXT,state TEXT,PRIMARY KEY(relation_id,ordinal)) WITHOUT ROWID;
CREATE TABLE policies(kind TEXT,id INTEGER,rule TEXT,value TEXT,disposition TEXT,PRIMARY KEY(kind,id,rule)) WITHOUT ROWID;
"""
GEOMSQL="SELECT key,way_id,ordinal,a,b,ax,ay,bx,by,length_mm FROM segments ORDER BY key"
RULES={'oneway','junction','access','vehicle','motor_vehicle','motorcar','barrier','ford','maxheight','maxwidth','maxweight','maxlength','maxaxleload','layer','level','bridge','tunnel','restriction','highway','conveying','surface','smoothness'}
def policies(db,k,i,t):
    db.executemany("INSERT INTO policies VALUES(?,?,?,?,?)",((k,i,key,v,'SOURCE_ONLY_NO_OEM_ENCODING') for key,v in sorted(t.items()) if key.split(':')[0] in RULES or 'conditional' in key.split(':')))

def projection(index,*,profile='all',tile_e7=50000,layout='xy',bbox=None):
    """Conservative spatial-cache key: all road memberships and exact coordinates.
    Changes to out-of-window road geometry may invalidate it; pure policy/address changes do not.
    """
    with closing(ro(index)) as src:
        digestor=hashlib.sha256()
        digestor.update(js([profile,boxes_for(profile,bbox),tile_e7,layout]).encode()+b'\n')
        sql="""SELECT w.id,r.ordinal,r.target_kind,r.target_id,n.lon_e7,n.lat_e7 FROM objects w
          LEFT JOIN refs r ON r.owner_kind=w.kind AND r.owner_id=w.id
          LEFT JOIN objects n ON n.kind=r.target_kind AND n.id=r.target_id
          WHERE w.kind='way' AND json_type(w.tags,'$.highway')='text' ORDER BY w.id,r.ordinal"""
        for row in src.execute(sql):digestor.update(js(row).encode()+b'\n')
        return digestor.hexdigest()
def rebind(index,previous,out,*,profile='all',tile_e7=50000,layout='xy',bbox=None):
    """Preserve physical/segment/point rows unchanged; issue new policy and provenance metadata."""
    out=Path(out)
    if os.path.lexists(out):raise FileExistsError(out)
    projected=projection(index,profile=profile,tile_e7=tile_e7,layout=layout,bbox=bbox)
    old=verify(previous)
    if old.get('projection_sha256')!=projected:raise ValueError('source geometry projection changed')
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        work=Path(tmp)/'g.sqlite'
        with closing(ro(index)) as src, closing(ro(previous)) as prev, closing(sqlite3.connect(work)) as db:
            prev.backup(db)
            receipt=json.loads(src.execute("SELECT value FROM manifest WHERE key='receipt'").fetchone()[0])
            for t in ('members','restrictions','policies'):db.execute('DELETE FROM '+t)
            for wid, in db.execute('SELECT id FROM ways ORDER BY id'):
                tagsrc=src.execute("SELECT tags FROM objects WHERE kind='way' AND id=?",(wid,)).fetchone()[0]
                t=json.loads(tagsrc);db.execute('UPDATE ways SET tags=?,name=? WHERE id=?',(tagsrc,t.get('name',''),wid))
                policies(db,'way',wid,t)
            policy_tables(src,db,boxes_for(profile,bbox))
            db.executemany('UPDATE meta SET v=? WHERE k=?',[(receipt['source_sha256'],'source_sha256'),(receipt['index_sha256'],'source_index_sha256')])
            db.commit()
        result=verify(work)
        if result['geometry_sha256']!=old['geometry_sha256']:raise ValueError('rebind geometric drift')
        os.link(work,out)
        return result
def policy_tables(src,db,boxes):
    for (i,) in db.execute('SELECT id FROM points ORDER BY id'):
        tags=json.loads(src.execute("SELECT tags FROM objects WHERE kind='node' AND id=?",(i,)).fetchone()[0])
        policies(db,'node',i,tags)
    for rid,tagstr in src.execute("""SELECT id,tags FROM objects WHERE kind='relation' AND (json_extract(tags,'$.type') LIKE 'restriction%' OR EXISTS (SELECT 1 FROM json_each(tags) WHERE key='restriction' OR key LIKE 'restriction:%')) ORDER BY id"""):
        members=list(src.execute("""SELECT r.ordinal,r.target_kind,r.target_id,r.role,o.id IS NOT NULL FROM refs r LEFT JOIN objects o
        ON r.target_kind=o.kind AND r.target_id=o.id WHERE r.owner_kind='relation' AND r.owner_id=? ORDER BY ordinal""",(rid,)))
        tagged=[]
        for n,k,i,role,exists in members:
            table={'way':'ways','node':'points'}.get(k)
            selected=table is not None and db.execute('SELECT 1 FROM '+table+' WHERE id=?',(i,)).fetchone() is not None
            state='MISSING_IN_SUPPLIED_SOURCE' if not exists else 'IN_GEOMETRY' if selected else 'IN_SOURCE_OUTSIDE_GEOMETRY'
            tagged.append((rid,n,k,i,role,state))
        if boxes is not None and not any(t[-1]=='IN_GEOMETRY' for t in tagged): continue
        db.execute('INSERT INTO restrictions VALUES(?,?)',(rid,tagstr))
        db.executemany('INSERT INTO members VALUES(?,?,?,?,?,?)',tagged)
        policies(db,'relation',rid,json.loads(tagstr))
def build(index,out,*,profile='all',tile_e7=50000,layout='xy',bbox=None):
    if layout not in ('xy','xy-reverse','A','B') or type(tile_e7) is not int or not 1<=tile_e7<=3600000000: raise ValueError('invalid physical layout')
    boxes=boxes_for(profile,bbox)
    out=Path(out)
    if os.path.lexists(out): raise FileExistsError(out)
    with tempfile.TemporaryDirectory(dir=out.parent,prefix='.o25geom-') as tmp:
        work=Path(tmp)/'g.sqlite'
        with closing(ro(index)) as src, closing(sqlite3.connect(work)) as db:
            receipt=json.loads(src.execute("SELECT value FROM manifest WHERE key='receipt'").fetchone()[0])
            if receipt.get('schema')!='omega023-osm-index/v1' or not re.fullmatch('[a-f0-9]{64}',receipt.get('source_sha256','')): raise ValueError('not a receipted O23 source index')
            db.executescript(SCHEMA)
            db.execute('CREATE TEMP TABLE slots(x INTEGER,y INTEGER,key TEXT,copy INTEGER)')
            # Keep missing nodes as holes; a truncated way must never become a straight link over the gap.
            for wid,tagstr in src.execute("SELECT id,tags FROM objects WHERE kind='way' AND json_type(tags,'$.highway')='text' ORDER BY id"):
                tags=json.loads(tagstr)
                rows=list(src.execute("""SELECT r.ordinal,r.target_kind,r.target_id,o.lon_e7,o.lat_e7
                  FROM refs r LEFT JOIN objects o ON o.kind=r.target_kind AND o.id=r.target_id
                  WHERE owner_kind='way' AND owner_id=? ORDER BY ordinal""",(wid,)))
                incomplete=any(k!='node' or x is None or y is None or n!=j for j,(n,k,i,x,y) in enumerate(rows))
                known=[(x,y) for _,k,_,x,y in rows if k=='node' and x is not None and y is not None]
                selected=boxes is None or any(intersects(x,y,x,y,r) for x,y in known for r in boxes)
                if not selected:
                    selected=any(a[3] is not None and b[3] is not None and a[4] is not None and b[4] is not None and intersects(a[3],a[4],b[3],b[4],r) for a,b in zip(rows,rows[1:]) for r in boxes)
                if incomplete or len(rows)<2:
                    if selected or incomplete: db.execute('INSERT INTO issues VALUES(?,?,?,?)',('way',wid,'INCOMPLETE_GEOMETRY',js({'selected':selected,'spatial_membership_unknown':not selected,'missing_refs':sum(x is None or y is None or k!='node' for _,k,_,x,y in rows)})))
                    continue
                if not selected: continue
                db.execute('INSERT INTO ways VALUES(?,?,?)',(wid,tags.get('name',''),tagstr))
                policies(db,'way',wid,tags)
                db.executemany('INSERT OR IGNORE INTO points VALUES(?,?,?)',((i,x,y) for _,_,i,x,y in rows))
                seen=collections.Counter()
                for left,right in zip(rows,rows[1:]):
                    ordinal,_,a,ax,ay=left; _,_,b,bx,by=right
                    seen[(a,b)]+=1
                    key=f'w{wid}:n{a}>n{b}#{seen[(a,b)]}'
                    db.execute('INSERT INTO segments VALUES(?,?,?,?,?,?,?,?,?,?)',(key,wid,ordinal,a,b,ax,ay,bx,by,mm(ax,ay,bx,by)))
                    p,q=(ax//tile_e7,ay//tile_e7),(bx//tile_e7,by//tile_e7)
                    db.execute('INSERT INTO slots VALUES(?,?,?,0)',(*p,key))
                    if p!=q: db.execute('INSERT INTO slots VALUES(?,?,?,1)',(*q,key))
            policy_tables(src,db,boxes)
            db.execute('CREATE INDEX temp.slot_tile ON slots(x,y,key)')
            for pid,(x,y) in enumerate(db.execute('SELECT DISTINCT x,y FROM slots ORDER BY x,y')):
                db.execute('INSERT INTO parcels VALUES(?,?,?)',(pid,x,y))
                sql='SELECT key,copy FROM slots WHERE x=? AND y=? ORDER BY key '+('DESC' if layout in ('B','xy-reverse') else 'ASC')
                db.executemany('INSERT INTO physical VALUES(?,?,?,?)',((pid,s,k,c) for s,(k,c) in enumerate(db.execute(sql,(x,y)))))
            meta={'schema':'omega025-neutral/v1','profile':profile,'bbox_e7':js(boxes),'projection_sha256':projection(index,profile=profile,tile_e7=tile_e7,layout=layout,bbox=bbox),'source_sha256':receipt['source_sha256'],'source_index_sha256':receipt['index_sha256'],'layout':layout,'tile_e7':str(tile_e7),'geometry_sha256':digest(db,GEOMSQL),'disposition':'LAB_NON_DRIVABLE_NOT_MP0','role_scope':'direct restriction relation with any compiled way or node; all members in source order; nested closure not certified','attribution':'© OpenStreetMap contributors; ODbL 1.0'}
            db.executemany('INSERT INTO meta VALUES(?,?)',sorted(meta.items()))
            db.commit()
        result=verify(work)
        os.link(work,out)
        return result

def verify(out):
    with closing(ro(out)) as db:
        if db.execute('PRAGMA integrity_check').fetchone()!=('ok',) or db.execute('PRAGMA foreign_key_check').fetchone(): raise ValueError('integrity/fk')
        meta=dict(db.execute('SELECT k,v FROM meta'))
        if meta.get('schema')!='omega025-neutral/v1' or meta.get('disposition')!='LAB_NON_DRIVABLE_NOT_MP0' or digest(db,GEOMSQL)!=meta.get('geometry_sha256'): raise ValueError('geometry digest/role')
        pids={r[0]:(r[1],r[2]) for r in db.execute('SELECT id,x,y FROM parcels ORDER BY id')}
        if list(pids.values())!=sorted(pids.values()) or list(pids)!=list(range(len(pids))): raise ValueError('parcel order')
        t=int(meta['tile_e7'])
        if any(keys!=sorted(keys,reverse=meta['layout'] in ('B','xy-reverse')) for keys in ([v[1] for v in it] for _,it in itertools.groupby(db.execute('SELECT parcel,key FROM physical ORDER BY parcel,slot'),key=lambda x:x[0]))):raise ValueError('physical slot/key ordering')
        for x,y,z in db.execute('SELECT min(slot),max(slot),count(*) FROM physical GROUP BY parcel'):
            if x!=0 or y+1!=z: raise ValueError('slot ordering')
        sql="""SELECT s.key,s.way_id,s.ordinal,s.a,s.b,s.ax,s.ay,s.bx,s.by,s.length_mm,p.x,p.y,q.x,q.y,
        f.copy,f.parcel FROM segments s JOIN points p ON p.id=s.a JOIN points q ON q.id=s.b LEFT JOIN physical f ON f.key=s.key ORDER BY s.way_id,s.ordinal,f.copy"""
        if db.execute("""SELECT 1 FROM segments GROUP BY way_id HAVING min(ordinal)<>0 OR max(ordinal)+1<>count(*) LIMIT 1""").fetchone(): raise ValueError('non-contiguous way geometry')
        prior=None; seen=None
        for (_,group) in itertools.groupby(db.execute(sql),key=lambda r:(r[1],r[2])):
            rows=list(group); key,w,n,a,b,ax,ay,bx,by,d,px,py,qx,qy,_,_=rows[0]
            if prior!=w: prior=w;seen=collections.Counter()
            seen[a,b]+=1
            if key!=f'w{w}:n{a}>n{b}#{seen[a,b]}' or (ax,ay,bx,by)!=(px,py,qx,qy) or d!=mm(px,py,qx,qy): raise ValueError('unbound logical segment/geometry')
            expected=[(0,(ax//t,ay//t))]
            if (bx//t,by//t)!=expected[0][1]: expected.append((1,(bx//t,by//t)))
            if [(r[-2],pids.get(r[-1])) for r in rows]!=expected: raise ValueError('missing or displaced owner/copy')
        tables=['ways','points','segments','physical','parcels','restrictions','members','policies','issues']
        return {**meta,'counts':{k:db.execute('SELECT count(*) FROM '+k).fetchone()[0] for k in tables},'member_states':dict(db.execute('SELECT state,count(*) FROM members GROUP BY state')),'native_permissions':0,'mp0_emitted':False}
def main():
    p=argparse.ArgumentParser(description=__doc__); sp=p.add_subparsers(dest='cmd',required=True)
    x=sp.add_parser('build'); x.add_argument('index'); x.add_argument('out'); x.add_argument('--profile',default='all');x.add_argument('--tile-e7',type=int,default=50000);x.add_argument('--layout',default='xy');x.add_argument('--bbox',type=int,nargs=4)
    sp.add_parser('verify').add_argument('out')
    a=vars(p.parse_args()); op=a.pop('cmd')
    print(js((build if op=='build' else verify)(**a)))
if __name__=='__main__': main()
