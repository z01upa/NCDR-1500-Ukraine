"""Compile qualified ordinary point streams and S5 sub-fields jointly in parcel space.
Do not supply an MP0 header, undefined S4 order or any road permission."""
import argparse, collections, contextlib, hashlib, json, os, sqlite3, struct, sys, tempfile
from pathlib import Path
D=Path("research/omega-native-open-blocker-001")
Q="""select s.key,s.a,s.b,s.ax,s.ay,s.bx,s.by,p.parcel,c.parcel
from segments s join physical p on s.key=p.key and p.copy=0
left join physical c on s.key=c.key and c.copy=1"""
def need(x,why):
    if not x:raise ValueError(why)
def setup(base):
    root=Path(base)/D
    sys.path[:0]=[str(root/"omega_absolute_028/mp0"),str(root/"omega_absolute_027/mp0")]
    from compile_028 import xy
    import scale_fields_027 as m
    from scale_read_027 import rq,rdmetric
    return m,m.core(base),xy,rq,rdmetric
def ro(p):return Path(p).resolve().as_uri()+"?mode=ro&immutable=1"
def fp(p):
    with open(p,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def dump(x):return json.dumps(x,sort_keys=True,separators=(',',':'))
def foreign_conflicts(db,rq):
    seen={};bad=set()
    for k,a,b,x,y,z,t,p,q in db.execute(Q+" where c.parcel is not null"):
        l,r=(rq(x),rq(y)),(rq(z),rq(t))
        if l==r:continue
        for tag,n in (((p,r),b),((q,l),a)):
            if seen.setdefault(tag,n)!=n:bad.add(tag)
    return bad
def reason(p,q,l,r,bad):
    if l==r:return 'COLLAPSED_E5_KEEP_LOGICAL'
    if q is not None and ((p,r) in bad or (q,l) in bad):return 'HOLD_DISTINCT_FOREIGN_IDS_AT_ONE_S2_XY'
    return None
def staged_scope(src,limit):
    if not limit:return None
    need(type(limit) is int and 1<=limit<=2048,'unqualified staged parcel count')
    pts={i:(x,y) for i,x,y in src.execute('select id,x,y from parcels')};rev={v:k for k,v in pts.items()}
    seed=src.execute('select parcel from physical group by parcel order by count(*) desc,parcel limit 1').fetchone()[0]
    queue=collections.deque([seed]);seen={seed};chosen=set()
    while queue and len(chosen)<limit:
        node=queue.popleft();chosen.add(node);x,y=pts[node]
        for pos in ((x-1,y),(x,y-1),(x,y+1),(x+1,y)):
            nxt=rev.get(pos)
            if nxt is not None and nxt not in seen:seen.add(nxt);queue.append(nxt)
    need(len(chosen)==limit,'connected tile patch unavailable')
    return chosen
def build(base,geo,layout,out,parcels=0):
    mod,n,xy,rq,indm=setup(base);gh,profile=mod.qualify(n,Path(geo))
    out=Path(out);need(layout in ('a','b') and out.name.endswith('.NON_DRIVABLE.sqlite') and not out.exists(),'expected new non-driveable output')
    with tempfile.TemporaryDirectory(dir=out.parent) as work,contextlib.closing(sqlite3.connect(ro(geo),uri=True)) as src:
        selected=staged_scope(src,parcels);bad=foreign_conflicts(src,rq);stage=Path(work)/'joined.sqlite'
        with contextlib.closing(sqlite3.connect(stage)) as w:
            w.executescript("""
            create table meta(k text primary key,v text not null) without rowid;
            create table pages(parcel integer primary key,n0 int,n2 int,s0 blob,s2 blob,span5 blob,typebits blob);
            create table slots(parcel int,slot int,key text,other int,primary key(parcel,slot),unique(parcel,key)) without rowid;
            create table nodes(parcel int,foreign_bit int,slot int,node int,primary key(parcel,foreign_bit,slot),unique(parcel,foreign_bit,node)) without rowid;
            create table holds(key text primary key,reason text not null) without rowid;
            """)
            w.executemany('insert into meta values(?,?)',sorted(dict(schema='029/typed-mp0-spans/1',profile=profile['profile'],geometry=gh,layout=layout,scope='PARTIAL_NOT_MP0_NON_DRIVABLE').items()))
            if parcels:w.execute('insert into meta values(?,?)',('staged_parcel_limit',str(parcels)))
            order='desc' if layout=='b' else 'asc'
            query="""select f.parcel,s.key,s.a,s.b,s.ax,s.ay,s.bx,s.by,p.parcel,c.parcel
            from physical f join segments s using(key) join physical p on p.key=f.key and p.copy=0
            left join physical c on c.key=f.key and c.copy=1 order by f.parcel,s.key """+order
            import itertools
            for parcel,seq in itertools.groupby(src.execute(query),lambda t:t[0]):
                if selected is not None and parcel not in selected:continue
                pts=[{},{}];edges=[]
                for _,k,a,b,x,y,z,t,p,q in seq:
                    if selected is not None and (p not in selected or (q is not None and q not in selected)):continue
                    left,right=(n.e5(x),n.e5(y)),(n.e5(z),n.e5(t));why=reason(p,q,left,right,bad)
                    if why:
                        if parcel==p:w.execute('insert into holds values(?,?)',(k,why))
                        continue
                    aa=int(parcel!=p);bb=int(q is not None and parcel!=q)
                    for side,node,coord in ((aa,a,left),(bb,b,right)):
                        need(pts[side].setdefault(node,coord)==coord,'typed ID has multiple positions')
                    edges.append((k,q if parcel==p else p,aa,bb,a,b,n.length(left,right)))
                if not edges:continue
                idx=[];streams=[]
                for side,nodes in enumerate(pts):
                    rr=sorted(nodes,key=lambda j:(nodes[j],j if layout=='a' else -j),reverse=bool(side and layout=='b'))
                    need(len(rr)<=65535 and len(edges)<=4096,'unsupported physical key range')
                    idx.append({nid:i for i,nid in enumerate(rr)});streams.append(xy([nodes[i] for i in rr],side,4096))
                    w.executemany('insert into nodes values(?,?,?,?)',((parcel,side,j,node) for j,node in enumerate(rr)))
                span=bytearray();types=bytearray()
                for i,(k,other,aa,bb,a,b,metric) in enumerate(edges):
                    span+=struct.pack('<HHI',idx[aa][a],idx[bb][b],metric);types+=struct.pack('<H',(aa<<12)|(bb<<13))
                    w.execute('insert into slots values(?,?,?,?)',(parcel,i,k,other))
                w.execute('insert into pages values(?,?,?,?,?,?,?)',(parcel,len(idx[0]),len(idx[1]),*streams,span,types))
            w.commit()
        result=verify(base,geo,stage);os.link(stage,out);return result
def verify(base,geo,out):
    mod,n,_,rq,metric=setup(base);gh,prof=mod.qualify(n,Path(geo));reader=n.support('h26');cnt=collections.Counter()
    sig=hashlib.sha256();phys=hashlib.sha256()
    with contextlib.closing(sqlite3.connect(ro(out),uri=True)) as w,contextlib.closing(sqlite3.connect(ro(geo),uri=True)) as src:
        meta=dict(w.execute('select * from meta'));layout=meta['layout']
        limit=meta.get('staged_parcel_limit');selected=staged_scope(src,int(limit)) if limit else None
        if limit is not None:need(limit==str(int(limit)) and int(limit)>0,'invalid staged limit')
        need(layout in ('a','b') and {k:v for k,v in meta.items() if k!='staged_parcel_limit'}==dict(schema='029/typed-mp0-spans/1',profile=prof['profile'],geometry=gh,layout=layout,scope='PARTIAL_NOT_MP0_NON_DRIVABLE'),'unqualified source/metadata')
        # Derive S2 ambiguity independently by counting ID sets; no producer hold table consulted.
        ids=collections.defaultdict(set)
        for k,a,b,x,y,z,t,p,q in src.execute(Q+' where c.parcel is not null'):
            l,r=(rq(x),rq(y)),(rq(z),rq(t))
            if l!=r:ids[p,r].add(b);ids[q,l].add(a)
        bad={tag for tag,v in ids.items() if len(v)>1};del ids
        erows=src.execute("""select f.parcel,s.key,s.a,s.b,s.ax,s.ay,s.bx,s.by,p.parcel,c.parcel
            from physical f join segments s using(key) join physical p on p.key=f.key and p.copy=0
            left join physical c on c.key=f.key and c.copy=1 order by f.parcel,s.key""")
        import itertools
        hold_seen=0
        for parcel,seq in itertools.groupby(erows,lambda r:r[0]):
            if selected is not None and parcel not in selected:continue
            expected={}
            for _,k,a,b,x,y,z,t,p,q in seq:
                if selected is not None and (p not in selected or (q is not None and q not in selected)):continue
                l,r=(rq(x),rq(y)),(rq(z),rq(t))
                why=('COLLAPSED_E5_KEEP_LOGICAL' if l==r else ('HOLD_DISTINCT_FOREIGN_IDS_AT_ONE_S2_XY' if q is not None and ((p,r) in bad or (q,l) in bad) else None))
                if why:
                    if parcel==p:
                        need(w.execute('select reason from holds where key=?',(k,)).fetchone()==(why,),'unaccounted hold');hold_seen+=1;cnt[why]+=1
                    continue
                expected[k]=[a,b,l,r,p,q,metric(l,r)]
            row=w.execute('select n0,n2,s0,s2,span5,typebits from pages where parcel=?',(parcel,)).fetchone()
            if not expected:need(row is None,'unexpected page');continue
            need(row,'missing page');n0,n2,b0,b2,b5,typ=row;cnt['pages']+=1
            for blob in (b0,b2,b5,typ):phys.update(hashlib.sha256(blob).digest())
            xy=[reader.xy_section(b0,n0,False), reader.xy_section(b2,n2,True) if n2 else []]
            need(list(xy[0])==sorted(xy[0]) and (n2 or not b2),'S0 order or S2 extent')
            ns=[dict(w.execute('select slot,node from nodes where parcel=? and foreign_bit=?',(parcel,j))) for j in (0,1)]
            need(all(list(sorted(ns[j]))==list(range(len(xy[j]))) for j in (0,1)),'invalid typed-slot inventory')
            used=[set(),set()]
            if len(set(xy[0]))<len(xy[0]):cnt['duplicate_local_xy_groups']+=sum(v>1 for v in collections.Counter(xy[0]).values())
            need(len(set(xy[1]))==len(xy[1]),'unqualified coincident foreigns')
            nn=len(expected);need(len(b5)==nn*8 and len(typ)==nn*2,'wrong span extent')
            rows=list(w.execute('select slot,key,other from slots where parcel=? order by slot',(parcel,)))
            need([v[1] for v in rows]==sorted(expected,reverse=layout=='b'),'declared layout/keys')
            for i,(slot,k,peer) in enumerate(rows):
                a,b,l,r,p,q,stored=expected[k];f,=struct.unpack_from('<H',typ,2*i);u,v,m=struct.unpack_from('<HHI',b5,8*i)
                aa=(parcel!=p);bb=(q is not None and parcel!=q);need((f,peer,slot)==((int(aa)<<12)|(int(bb)<<13),q if parcel==p else p,i),'incorrect locality/slot')
                need((ns[aa].get(u),ns[bb].get(v),xy[aa][u],xy[bb][v],m)==(a,b,l,r,stored),'physical evidence mismatch')
                used[aa].add(u);used[bb].add(v)
                cnt['physical_spans']+=1;cnt['physical_nodes']+=0
                if parcel==p:cnt['logical_emitted']+=1;cnt['reciprocal_pairs']+=int(q is not None)
            cnt['physical_nodes']+=n0+n2
            need(all(used[j]==set(ns[j]) for j in (0,1)),'unused physical node')
            for k,rec in sorted(expected.items()):sig.update((dump([parcel,k,rec])+'\n').encode())
        for table,k in [('slots','physical_spans'),('nodes','physical_nodes'),('pages','pages')]:need(w.execute('select count(*) from '+table).fetchone()[0]==cnt[k],'unexpected extra '+table)
        need(w.execute('select count(*) from holds').fetchone()[0]==hold_seen,'extra held edge')
    return {**meta,**dict(cnt),'physical_sha256':phys.hexdigest(),'logical_sha256':sig.hexdigest(),'file_sha256':fp(out),'complete_mp0':False,'native_transitions':0,'new_road_permissions':0}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='action',required=True)
    for cmd in ('build','verify'):
        sp=sub.add_parser(cmd);sp.add_argument('base',type=Path);sp.add_argument('geometry',type=Path)
        if cmd=='build':sp.add_argument('layout',choices='ab');sp.add_argument('--parcels',type=int,default=0)
        sp.add_argument('out',type=Path)
    a=p.parse_args();res=build(a.base,a.geometry,a.layout,a.out,a.parcels) if a.action=='build' else verify(a.base,a.geometry,a.out);print(json.dumps(res,sort_keys=True,indent=2))

    if os.environ.get('OMEGA029_CHILD_USAGE'):
        import resource
        Path(os.environ['OMEGA029_CHILD_USAGE']).write_text(str(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss))
