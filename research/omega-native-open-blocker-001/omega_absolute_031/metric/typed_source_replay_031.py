"""Build ONLY a private verification table of the dated union edges directly from the exact regional PBF, independently of the O23 source SQL. Not a map compiler."""
from collections import Counter
from itertools import pairwise
import argparse,hashlib,json,math,sqlite3
from pathlib import Path
import osmium
SOURCE='10637d1d2c66cf2f01afc09493dc42e4c4e44341fbaabc51d0d3045885291552'
GEOM='0b10ee5b70c7e9a20e62396f781489920e2ecd5ef98068aa1998faf7bc29dd2b'
BOX=((361400000,499200000,363700000,500800000),(360500000,499100000,361400000,499950000),(348800000,483500000,352000000,485500000),(332800000,478400000,335400000,481500000))
def select(line):
    for (_,x,y),(_,z,w) in pairwise(line):
        for a,b,c,d in BOX:
            if max(x,z)<a or min(x,z)>c or max(y,w)<b or min(y,w)>d:continue
            t=[(z-x)*(Y-y)-(w-y)*(X-x) for X,Y in [(a,b),(a,d),(c,b),(c,d)]]
            if min(t)<=0<=max(t):return True
    return False
def mm(ax,ay,bx,by):
    k=math.pi/1800000000
    m=math.sin((by-ay)*k/2)**2+math.cos(ay*k)*math.cos(by*k)*math.sin((bx-ax)*k/2)**2
    return round(12742017600*math.asin(math.sqrt(min(1,max(0,m)))))
def run(pbf,db,receipt):
    with pbf.open('rb') as f:
        if hashlib.file_digest(f,'sha256').hexdigest()!=SOURCE:raise ValueError('regional source pin mismatch')
    if db.exists():raise FileExistsError('requires new private output')
    c=sqlite3.connect(db);c.execute('create table segments(key text primary key, way_id integer,ordinal integer,a integer,b integer,ax integer,ay integer,bx integer,by integer,length_mm integer) without rowid')
    class Ways(osmium.SimpleHandler):
        def way(self,w):
            if w.tags.get('highway') is None:return
            seq=[]
            for nd in w.nodes:
                if not nd.location.valid():return
                seq.append((nd.ref,nd.location.x,nd.location.y))
            if not select(seq):return
            occ=Counter()
            def rows():
                for i,((a,x,y),(b,z,t)) in enumerate(pairwise(seq)):
                    occ[(a,b)]+=1
                    yield (f'w{w.id}:n{a}>n{b}#{occ[(a,b)]}',w.id,i,a,b,x,y,z,t,mm(x,y,z,t))
            c.executemany('insert into segments values(?,?,?,?,?,?,?,?,?,?)',rows())
    Ways().apply_file(str(pbf),locations=True,idx='sparse_mem_array');c.commit()
    h=hashlib.sha256(); n=0
    for r in c.execute('select * from segments order by key'):
        h.update(json.dumps(r,separators=(',',':')).encode()+b'\n');n+=1
    c.close()
    if n!=537291 or h.hexdigest()!=GEOM:raise ValueError(f'logical collection mismatch {n}, {h.hexdigest()}')
    with db.open('rb') as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
    receipt.write_text(json.dumps(dict(pinned_source_pbf=SOURCE,logical_segments=n,full_sorted_geometry_sha256=GEOM,private_verification_db_sha256=sha,scope='Full O25 logical key, ordinal, typed ends, E7 geometry and length matched. Separate SQLite layout not mistaken for original O29 byte identity.'),sort_keys=True,indent=2)+'\n')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('pbf',type=Path);p.add_argument('private_database',type=Path);p.add_argument('public_receipt',type=Path);a=p.parse_args();run(a.pbf,a.private_database,a.public_receipt)
