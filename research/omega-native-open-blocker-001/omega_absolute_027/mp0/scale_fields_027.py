"""Scale the pinned O26 partial field writers. Private NON_DRIVABLE directories only."""
import argparse, collections, contextlib, fcntl, hashlib, importlib.util, json, os, sqlite3, struct, tempfile
from pathlib import Path
from urllib.parse import quote
D='research/omega-native-open-blocker-001/omega_absolute_026/geometry/native_fields_026.py'
PIN='157a487e37fb76b45631923409605abaaa3d869e2c109d345b2c89a7983faf0b'
FILES=('S0.body','S4.body','S5.body','slots.sqlite')
STATUS='LAB_NON_DRIVABLE_DETACHED_FIELDS'
def must(x,m):
    if not x:raise ValueError(m)
def sha(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def dump(x):return (json.dumps(x,sort_keys=True,indent=2,ensure_ascii=False)+'\n').encode()
def readonly(p):
    p=Path(p).resolve(strict=True)
    must(not any(Path(str(p)+s).exists() for s in ('-wal','-journal')),'unsealed SQLite input')
    return sqlite3.connect('file:'+quote(str(p),safe='/')+'?immutable=1&mode=ro',uri=True)
def core(base):
    p=Path(base).resolve()/D;must(sha(p)==PIN,'O26 field module unpinned')
    spec=importlib.util.spec_from_file_location('scale_o26',p)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def qualify(n,p):
    fp=sha(p)
    rows=[(k,r) for h in ('historical','regional') for k,v in n.support(h).items() for r in v['runs'] if r['sqlite_sha256']==fp]
    must(rows,'source is not an exact O25 geometry database')
    return fp,rows[0][1]['verify']
def inventory(d):
    return {k:{'bytes':(d/k).stat().st_size,'sha256':sha(d/k)} for k in FILES}
def adjacent(src):
    degree=dict(src.execute('select id,count(*) from (select a id from segments union all select b id from segments) group by id'))
    # Distinct typed source nodes at one E5 position must not become an S4 junction.
    src.execute('create temp table xy as select id,e5(x) x,e5(y) y from points')
    collisions=set(src.execute('select x,y from xy group by x,y having count(*)>1'))
    return degree,collisions
SCHEMA="""
CREATE TABLE panels(panel integer primary key,s0off integer,s0size integer,s4off integer,s4size integer,s5off integer,s5size integer);
CREATE TABLE s0(panel integer,slot integer,node integer,x integer,y integer,primary key(panel,slot),unique(panel,node)) WITHOUT ROWID;
CREATE TABLE s5(panel integer,slot integer,key text unique,way integer,a integer,b integer,primary key(panel,slot)) WITHOUT ROWID;
CREATE TABLE holds(key text primary key,reason text,way integer,a integer,b integer,ax integer,ay integer,bx integer,by integer) WITHOUT ROWID;
CREATE TABLE s4_holds(panel integer,slot integer,reason text,primary key(panel,slot)) WITHOUT ROWID;
CREATE TABLE seam_occurrences(parcel integer,neutral_slot integer,key text,owner_panel integer,owner_slot integer,disposition text,primary key(parcel,neutral_slot)) WITHOUT ROWID;
"""
def generate(base,geo,stage,layout):
    n=core(base);fp,expected=qualify(n,geo)
    with contextlib.closing(readonly(geo)) as s,contextlib.closing(sqlite3.connect(stage/'slots.sqlite')) as out,contextlib.ExitStack() as stack:
        s.create_function('e5',1,n.e5,deterministic=True)
        meta=dict(s.execute('select k,v from meta'))
        must(all(expected[k]==meta[k] for k in ('source_sha256','source_index_sha256','geometry_sha256','profile','disposition')),'manifest does not match pinned input')
        deg,collide=adjacent(s);b0,b4,b5=[stack.enter_context((stage/k).open('wb')) for k in FILES[:3]]
        out.execute('pragma journal_mode=off');out.executescript(SCHEMA)
        q={};rows=[];panel=0;last=None;max_err=0;head_counts=collections.Counter();hold_counts=collections.Counter()
        def flush():
            nonlocal panel
            if not rows:return
            pts=sorted(q);slots={pt:i for i,pt in enumerate(pts)};incs=collections.defaultdict(list)
            offs=[k.tell() for k in (b0,b4,b5)];b0.write(n.support('s0').new_s0(pts))
            out.executemany('insert into s0 values(?,?,?,?,?)',((panel,j,q[t],*t) for j,t in enumerate(pts)))
            for i,(k,w,a,b,p,z,metric) in enumerate(rows):
                b5.write(struct.pack('<HHI',slots[p],slots[z],metric));incs[a].append((i,0));incs[b].append((i,1))
                out.execute('insert into s5 values(?,?,?,?,?,?)',(panel,i,k,w,a,b))
            for j,t in enumerate(pts):
                node=q[t];refs=incs[node];d=len(refs)
                why=('E5_SHARED_BY_DISTINCT_TYPED_NODES' if t in collide else 'INCIDENCE_OUTSIDE_EMITTED_PANEL' if deg[node]!=d else 'ARITY_OUTSIDE_CONFIRMED_1_2' if d not in (1,2) else None)
                if why:out.execute('insert into s4_holds values(?,?,?)',(panel,j,why));head_counts[why]+=1;continue
                head=d|sum(side<<(4+i) for i,(_,side) in enumerate(refs))
                b4.write(struct.pack('<HB',j,head)+b''.join(struct.pack('<H',edge) for edge,_ in refs));head_counts['emitted']+=1
            r=[(off,k.tell()-off) for off,k in zip(offs,(b0,b4,b5))]
            out.execute('insert into panels values(?,?,?,?,?,?,?)',(panel,*r[0],*r[1],*r[2]));rows.clear();q.clear();panel+=1
        order='asc' if layout=='a' else 'desc'
        for parcel,k,w,a,b,ax,ay,bx,by in s.execute('select parcel,g.key,way_id,a,b,ax,ay,bx,by from physical p join segments g using(key) where copy=0 order by parcel '+order+',slot '+order):
            p=(n.e5(ax),n.e5(ay));z=(n.e5(bx),n.e5(by))
            max_err=max(max_err,abs(ax-100*p[0]),abs(ay-100*p[1]),abs(bx-100*z[0]),abs(by-100*z[1]))
            why='E5_COLLAPSED_PRESERVE_DISTINCT_SOURCE_ENDPOINTS' if p==z else None
            if not why:
                try: metric=n.length(p,z)
                except ValueError as e:why='METRIC_HELD:'+str(e)
            if why:
                out.execute('insert into holds values(?,?,?,?,?,?,?,?,?)',(k,why,w,a,b,ax,ay,bx,by));hold_counts[why]+=1;continue
            if parcel!=last or len(rows)>=1023 or q.get(p,a)!=a or q.get(z,b)!=b:flush()
            last=parcel;q[p]=a;q[z]=b;rows.append((k,w,a,b,p,z,metric))
        flush()
        # A neutral copied occurrence identifies the SAME logical segment. It is NOT a Siemens seam.
        for parcel,ns,k in s.execute('select parcel,slot,key from physical where copy=1 order by 1,2'):
            row=out.execute('select panel,slot from s5 where key=?',(k,)).fetchone()
            if row is None:must(out.execute('select 1 from holds where key=?',(k,)).fetchone(),'copy has no owner or hold')
            out.execute('insert into seam_occurrences values(?,?,?,?,?,?)',(parcel,ns,k,*(row or (None,None)),'REFERENCE_TO_OWNER_ONLY' if row else 'OWNER_HELD'))
        out.commit();ct={k:out.execute('select count(*) from '+k).fetchone()[0] for k in ('panels','s0','s5','holds','seam_occurrences')}
    m={'schema':'omega027/physical-fields/1','status':STATUS,'layout':layout,'profile':meta['profile'],'geometry_sha256':fp,'source_sha256':meta['source_sha256'],'logical_geometry_sha256':meta['geometry_sha256'],'artifacts':inventory(stage),'counts':ct,'s4':dict(head_counts),'hold_reasons':dict(hold_counts),'max_axis_rounding_error_e7':max_err,'native_permissions':0,'mp0_emitted':False,'drivable':False,'release':'BLOCKER 001 / NO_GO','license':'© OpenStreetMap contributors; ODbL 1.0'}
    (stage/'BUILD.json').write_bytes(dump(m));return m
def build(base,geo,directory,layout='a'):
    out=Path(directory);must(layout in ('a','b') and out.name.endswith('.NON_DRIVABLE') and not out.is_symlink() and not out.exists(),'new private .NON_DRIVABLE output required')
    with tempfile.TemporaryDirectory(dir=out.parent,prefix='.fields027-') as t:
        d=Path(t)/'private.NON_DRIVABLE';d.mkdir();m=generate(base,geo,d,layout)
        verify(base,geo,d)
        fd=os.open(out.parent,os.O_DIRECTORY)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX);must(not out.exists() and not out.is_symlink(),'refuse replacement');os.rename(d,out)
        finally:os.close(fd)
        return m
def verify(base,geo,directory):
    from scale_read_027 import read
    return read(base,geo,directory)
if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('action',choices=('build','verify'));a.add_argument('base');a.add_argument('geometry');a.add_argument('output');a.add_argument('--layout',choices=('a','b'),default='a');k=a.parse_args()
    print(json.dumps(build(k.base,k.geometry,k.output,k.layout) if k.action=='build' else verify(k.base,k.geometry,k.output),sort_keys=True))
