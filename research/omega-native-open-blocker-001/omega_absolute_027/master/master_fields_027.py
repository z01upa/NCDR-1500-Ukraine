"""Independent physical receipt over detached MP0 field bytes, never a route or a complete MP0."""
import hashlib, importlib.util, json, math, sqlite3, struct, tempfile
from contextlib import closing, ExitStack
from pathlib import Path

P='research/omega-native-open-blocker-001/'
WITNESSES={
    P+'omega_absolute_025/geometry/REGIONAL-BUILD-RECEIPTS.json':'ec5405e813791328a55c2169d229403a1a41aaefd71a67621be770701c888236',
    P+'omega_absolute_025/geometry/H26-TWIN-BUILDS.json':'3884bd88deaaa27c99d7191130386ea4083fa5a0844e0f3b141fd6109fe3f58d'}
READER=('research/omega-armageddon/factory/tools/NCDR224_INDEPENDENT_VERIFIER.py','773f658ae1a67368eee1cd91fae72dbc94fc57496b9d5e9623b0e13bfdbce90c')
def must(b,msg):
    if not b:raise ValueError(msg)
def sha(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def pinned(base,fixture):
    p=Path(base)/fixture[0]
    must(sha(p)==fixture[1],'baseline changed: '+fixture[0]);return p
def module(name,path):
    s=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m
def geo_info(base,geo):
    geo=Path(geo).resolve(strict=True);must(not any(Path(str(geo)+suffix).exists() for suffix in ('-wal','-journal')),'geometry not sealed')
    pin=sha(geo)
    for k,h in WITNESSES.items():
        for name,case in json.loads(pinned(base,(k,h)).read_bytes()).items():
            for run in case['runs']:
                if run['sqlite_sha256']==pin:
                    return name,pin,run['verify']
    raise ValueError('unqualified geometry: no matching independent base receipt')
def snap(x): # integer ties-to-even, also for negative values
    q,r=divmod(x,100);return q+(r>50 or (r==50 and q%2!=0))
def wiresize(a,b):
    rad=math.pi/18000000
    dx=(a[0]-b[0])*math.cos(((a[1]+b[1])//2)*rad)*6378137.
    dy=(a[1]-b[1])*6356752.3
    return int(math.floor(math.hypot(dx,dy)*rad*3937/1200+0.5))
def take(f,n):
    must(isinstance(n,int) and 0<=n<=4*1024*1024,'panel extent exceeds bounded decoder')
    b=f.read(n);must(len(b)==n,'truncated panel');return b
def ro(p):
    return sqlite3.connect(Path(p).resolve(strict=True).as_uri()+'?mode=ro&immutable=1',uri=True)
def review(base,geo,bundle,tempdir=None):
    """Decode actual streams, compare against qualified source geometry; no writes to source."""
    profile,pin,e=geo_info(base,geo)
    must(bundle.profile==profile and bundle.geometry_sha256==pin,'wrong bundle/source profile')
    s0read=module('o27_field_s0_reader',pinned(base,READER)).s0
    with ExitStack() as stack:
        tmp=Path(stack.enter_context(tempfile.TemporaryDirectory(dir=tempdir)))/'slots.sqlite'
        with bundle.open('MP0.SLOTS') as f, tmp.open('xb') as out:
            while buf:=f.read(1<<20):out.write(buf)
        idx=stack.enter_context(closing(ro(tmp)))
        idx.execute('attach database ? as src',(Path(geo).resolve().as_uri()+'?mode=ro&immutable=1',))
        get=lambda query,*args:idx.execute(query,args)
        wire=[stack.enter_context(bundle.open(k)) for k in ['MP0.S0','MP0.S4','MP0.S5']]
        ends=[0]*3; totals=[0]*3;npanels=0
        idx.execute('create temp table seen(key text primary key, fld blob not null) without rowid')
        idx.create_function('snap',1,snap,deterministic=True)
        src_degree=dict(get('select a,count(*) from (select a from src.segments union all select b from src.segments) group by a'))
        collisions=set(get('select snap(x),snap(y) from src.points group by snap(x),snap(y) having count(*)>1'))
        for panel,*r in get('select panel,s0off,s0size,s4off,s4size,s5off,s5size from panels order by panel'):
            blobs=[]
            for i,(off,n) in enumerate(zip(r[::2],r[1::2])):
                must(off==ends[i],'gapped, reordered or overlapping panel extent');ends[i]+=n
                blobs.append(take(wire[i],n))
            s0,s4,s5=blobs;npanels+=1
            count=get('select count(*) from s0 where panel=?',panel).fetchone()[0]
            coords,_=s0read(s0,count)
            pts=list(get('select t.slot,t.node,p.x,p.y from s0 t left join src.points p on p.id=t.node where panel=? order by t.slot',panel))
            must(len(coords)==len(pts)==count and count>0,'point count')
            nodes=[]
            for i,(slot,node,x,y) in enumerate(pts):
                must(slot==i and x is not None and tuple(coords[i])==(snap(x),snap(y)),'decoded S0 differs from pinned E7')
                nodes.append(node)
            arms={i:{} for i in range(count)}
            logical=list(get('select t.slot,t.key,t.way,t.a,t.b,s.way_id,s.a,s.b from s5 t left join src.segments s using(key) where panel=? order by t.slot',panel))
            must(len(s5)==len(logical)*8,'S5 extent/index coverage')
            for i,(u,v,w) in enumerate(struct.iter_unpack('<HHI',s5)):
                slot,k,way,a,b,orig,aa,bb=logical[i]
                must(i==slot and (way,a,b)==(orig,aa,bb) and u<count and v<count and u!=v and (a,b)==(nodes[u],nodes[v]),'S5 orientation/index differs from typed source')
                au,bv=tuple(coords[u]),tuple(coords[v])
                must(au!=bv and w==wiresize(au,bv),'S5 metric differs from independent readback')
                arms[u][i]=0;arms[v][i]=1
                idx.execute('insert into seen values(?,?)',(k,struct.pack('<qqqqI',*au,*bv,w)))
            at=0;already=set()
            while at<len(s4):
                slot,flags=struct.unpack_from('<HB',s4,at);at+=3
                degree=flags&15;side=flags>>4
                must(1<=degree<=2 and slot not in already and side<1<<degree,'sparse S4 degree or orientation');already.add(slot)
                rr=struct.unpack_from('<'+'H'*degree,s4,at);at+=2*degree
                must(len(set(rr))==degree and arms.get(slot)=={arm:(side>>i)&1 for i,arm in enumerate(rr)},'S4/S5 incidence disagreement')
            eligible={i for i,local in arms.items() if tuple(coords[i]) not in collisions and len(local)==src_degree[nodes[i]] and len(local) in (1,2)}
            must(eligible==already,'false S4 completion for typed-node collision or partial incidence')
            totals=[totals[0]+len(pts),totals[1]+len(already),totals[2]+len(logical)]
        for f in wire:must(not f.read(1),'unindexed trailing bytes')
        N=idx.execute('select count(*) from src.segments').fetchone()[0]
        holds=get('select count(distinct key),count(*) from holds').fetchone()
        must(holds[0]==holds[1] and N==totals[2]+holds[0],'held and emitted accounting')
        must(not get('select 1 from holds h left join src.segments s using(key) left join seen t using(key) where s.key is null or t.key is not null limit 1').fetchone(),'held key not exclusive or source-absent')
        seam=get('select count(*) from seam_occurrences').fetchone()[0]
        must(seam==get('select count(*) from src.physical where copy=1').fetchone()[0],'neutral-copy witness coverage')
        must(not get("""select 1 from seam_occurrences t left join src.physical p on p.parcel=t.parcel and p.slot=t.neutral_slot
         left join s5 g on g.key=t.key left join holds h on h.key=t.key
         where p.key is null or p.key!=t.key or p.copy!=1 or not ((g.key is not null and t.owner_panel is g.panel and
         t.owner_slot is g.slot and t.disposition='REFERENCE_TO_OWNER_ONLY') or (h.key is not null and t.owner_panel is null
         and t.owner_slot is null and t.disposition='OWNER_HELD')) limit 1""").fetchone(),'foreign neutral-copy reference')
        h=hashlib.sha256()
        for k,b in get('select key,fld from seen order by key'):
            bkey=k.encode();h.update(struct.pack('<H',len(bkey))+bkey+b)
        return dict(profile=profile,source_geometry_db_sha256=pin,source_sha256=e['source_sha256'],panels=npanels,s0_points=totals[0],neutral_copy_references=seam,s4_partial_heads=totals[1],physical_s5=totals[2],unique_held=holds[0],logical_field_sha256=h.hexdigest(),scope='ORDINARY_DETACHED_FIELDS; NOT MP0 OR OEM',native_permissions=0)
