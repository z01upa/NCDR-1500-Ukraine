"""O26: compile detached, incomplete Siemens field ranges from an exact O25 real geometry.
No MP0 envelope, no opaque fields or permissions. Private directories only.
"""
import argparse, collections, fcntl, hashlib, importlib.util, json, math, os, sqlite3, struct, sys
from functools import lru_cache
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote

D=Path(__file__).resolve().parent
H="research/omega-native-open-blocker-001/"
F="research/omega-armageddon/factory/tools/"
PINS={
 "s0": (F+"NCDR224_NATIVE_PARCEL_WRITER.py","7d13e8d26f0249485db571022c2ba9d4f6b99d454d1b4e9a652db21b9e8341c1"),
 "reader": (F+"NCDR224_INDEPENDENT_VERIFIER.py","773f658ae1a67368eee1cd91fae72dbc94fc57496b9d5e9623b0e13bfdbce90c"),
 "h26": (H+"map_factory_002/h26_metric_readback.py","af03b278333fe65f4ec8d5b293e950205f21cbde8036b2dede922ce299d9a80d"),
 "decimal": (H+"map_factory_002/osm_metric_readback.py","c366104da6a89f33528651ccfee2857dd3814f2ae09235559b1844dbc17145b1"),
 "regional": (H+"omega_absolute_025/geometry/REGIONAL-BUILD-RECEIPTS.json","ec5405e813791328a55c2169d229403a1a41aaefd71a67621be770701c888236"),
 "historical":(H+"omega_absolute_025/geometry/H26-TWIN-BUILDS.json","3884bd88deaaa27c99d7191130386ea4083fa5a0844e0f3b141fd6109fe3f58d"),
}
NAMES=("S0.runs","S4.fields","S5.fields")
STATUS="LAB_NON_DRIVABLE_DETACHED_NATIVE_FIELDS"
DEFAULT={"kharkiv":89503763,"pisochyn":23297170,"dnipro":4422341,"kryvyi-rih":25950684,"multiregion-windows":89503763,"h26":89503763}
MAX_EDGES=1023
def need(test,msg):
    if not test: raise ValueError(msg)
def sha(b): return hashlib.sha256(b).hexdigest()
def hashfile(p):
    with Path(p).open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()
def dump(d): return (json.dumps(d,ensure_ascii=False,sort_keys=True,indent=2,allow_nan=False)+"\n").encode()
@lru_cache(None)
def support(key):
    root=os.environ.get("OMEGA026_BASE")
    for pd in ([Path(root)] if root else [])+list(D.parents):
        p=pd/PINS[key][0]
        if p.is_file(): break
    else: raise ValueError("set OMEGA026_BASE to checkout containing pinned O25 sources")
    b=p.read_bytes();need(sha(b)==PINS[key][1],"baseline helper or receipt changed: "+key)
    if p.suffix==".json":return json.loads(b)
    spec=importlib.util.spec_from_file_location("o26_geom_"+key,p)
    module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;exec(compile(b,p,"exec"),vars(module));return module
def e5(val):
    q,r=divmod(val,100)
    return q+int(r>50 or (r==50 and q%2))
def length(a,b):
    rad=math.pi/18_000_000
    lat=(a[1]+b[1])//2
    need(a!=b and 0<=min(a[1],b[1]) and max(a[1],b[1])<=9_000_000 and abs(a[0]-b[0])<=18_000_000,"outside confirmed straight metric domain")
    need(abs(a[0]-b[0])<=373771 and abs(a[1]-b[1])<=158907,"outside measured straight-edge envelope")
    w=math.floor(math.hypot((b[0]-a[0])*math.cos(lat*rad)*6378137.0,(b[1]-a[1])*6356752.3)*rad*(3937/1200)+0.5)
    need(2<=w<=812459,"sentinel/unrepresentable metric");return w
def fetch(dbfile,way):
    dbfile=Path(dbfile).resolve(strict=True)
    need(not any(Path(str(dbfile)+x).exists() for x in ("-wal","-journal")),"input has unsealed SQLite sidecar")
    keyhash=hashfile(dbfile)
    by_profile={**support("regional"),**support("historical")}
    found=[(prof,row["verify"]) for prof,batch in by_profile.items() for row in batch["runs"] if row["sqlite_sha256"]==keyhash]
    need(found,"geometry file does not match a pinned O25 physical SQL generation")
    profile,expected=found[0]
    conn=sqlite3.connect("file:"+quote(str(dbfile),safe="/")+"?mode=ro&immutable=1",uri=True)
    try:
        meta=dict(conn.execute("SELECT k,v FROM meta"))
        need(all(meta[k]==expected[k] for k in ("profile","source_sha256","source_index_sha256","geometry_sha256","disposition")),"profile/source stamp mismatch")
        way=DEFAULT[profile] if way is None else int(way)
        w=conn.execute("select name,tags from ways where id=?",(way,)).fetchone()
        need(w and w[0] and json.loads(w[1]).get("name")==w[0],"missing named OSM way")
        rows=list(conn.execute("select ordinal,key,a,b,ax,ay,bx,by from segments where way_id=? order by ordinal limit ?",(way,MAX_EDGES+1)))
        need(0<len(rows)<=MAX_EDGES,"way not representable as one bounded simple-path panel")
        sourcepoints={};edges=[];last=None
        def put(node,x,y):
            pt=(x,y)
            need(sourcepoints.setdefault(node,pt)==pt and conn.execute("select x,y from points where id=?",(node,)).fetchone()==pt,"inconsistent source node coordinate")
        for idx,(ord_,key,a,b,ax,ay,bx,by) in enumerate(rows):
            need(ord_==idx and (idx==0 or a==last) and a!=b and b not in sourcepoints,"not an entire ordered open simple way")
            need(key==f"w{way}:n{a}>n{b}#1","source occurrence key mismatch")
            put(a,ax,ay);put(b,bx,by);last=b;edges.append(dict(slot=idx,key=key,a=a,b=b))
        # Test known external incidences against the *entire source view*, not only selected rows.
        # No closed-network/permitted-movement inference from absence in this view.
        conn.execute("create temp table ids(id integer primary key)")
        conn.executemany("insert into ids values (?)",[(i,) for i in sourcepoints])
        outside={r[0] for r in conn.execute("select a from segments where a in ids and way_id!=? union select b from segments where b in ids and way_id!=?",(way,way))}
        xy={k:tuple(map(e5,pt)) for k,pt in sourcepoints.items()}
        need(len(set(xy.values()))==len(xy),"quantized/typed collision inside selected way")
        # Distinct points from elsewhere in the source view must never become the same local identity.
        conn.create_function("to_e5",1,e5,deterministic=True)
        conn.execute("create temp table spots(x integer,y integer,primary key(x,y)) without rowid")
        conn.executemany("insert into spots values (?,?)",xy.values())
        collisions={tuple(v) for v in conn.execute("select to_e5(x),to_e5(y) from points where id not in ids and (to_e5(x),to_e5(y)) in spots")}
        held={i:"NONSELECTED_TYPED_NODE_AT_SAME_E5" if xy[i] in collisions else "HAS_UNSELECTED_SOURCE_INCIDENCE" for i in sourcepoints if i in outside or xy[i] in collisions}
        return (keyhash,meta,way,w[0],edges,xy,held)
    finally: conn.close()
def compile_fields(dbfile,way=None):
    fp,meta,way,name,rows,xy,held=fetch(dbfile,way)
    order=sorted(xy,key=lambda k:xy[k]);slots={k:i for i,k in enumerate(order)}
    points=[xy[k] for k in order];inc=collections.defaultdict(list);buf=bytearray()
    for i,r in enumerate(rows):
        a,b=r["a"],r["b"];inc[a].append((i,0));inc[b].append((i,1))
        buf+=struct.pack("<HHI",slots[a],slots[b],length(xy[a],xy[b]))
    s4=bytearray()
    for k in order:
        if k in held:continue
        refs=inc[k];degree=len(refs);need(1<=degree<=2,"simple-path compact head domain")
        head=degree | sum(side<<(4+j) for j,(_,side) in enumerate(refs))
        # Detached transport: slot, native byte +0, then ONLY active little-endian arms from +2.
        s4+=struct.pack("<HB",slots[k],head)+b"".join(struct.pack("<H",e) for e,_ in refs)
    body=dict(zip(NAMES,(support("s0").new_s0(points),bytes(s4),bytes(buf)),strict=True))
    manifest=dict(schema="omega026-native-fields/v1",status=STATUS,geometry_sha256=fp,profile=meta["profile"],
        source_sha256=meta["source_sha256"],source_index_sha256=meta["source_index_sha256"],way_id=way,name=name,
        node_ids=order,edges=rows,withheld_s4={str(slots[k]):v for k,v in held.items()},
        geometry_only=True,mp0_emitted=False,drivable=False,native_permissions=0,
        license="© OpenStreetMap contributors; ODbL 1.0; https://www.openstreetmap.org/copyright",
        artifacts={k:{"bytes":len(v),"sha256":sha(v)} for k,v in body.items()})
    return manifest,body
def read_fields(directory):
    p=Path(directory)
    need(p.name.endswith(".NON_DRIVABLE") and p.is_dir() and not p.is_symlink(),"expected lab directory")
    need(set(x.name for x in p.iterdir())==set(NAMES)|{"BUILD.json"},"detached file inventory differs")
    for f in p.iterdir():need(f.is_file() and not f.is_symlink() and f.stat().st_size<=2_000_000,"invalid detached file")
    m=json.loads((p/"BUILD.json").read_bytes())
    need(m["schema"]=="omega026-native-fields/v1" and m["status"]==STATUS and m["mp0_emitted"] is False and m["drivable"] is False and m["native_permissions"]==0,"wrong release disposition")
    b={k:(p/k).read_bytes() for k in NAMES}
    need(m["artifacts"]=={k:dict(bytes=len(v),sha256=sha(v)) for k,v in b.items()},"field SHA/extent differs")
    ids=m["node_ids"];n=len(ids)
    need(2<=n<=MAX_EDGES+1 and len(set(ids))==n and all(type(v) is int and v>0 for v in ids),"node identity/size")
    points,_=support("reader").s0(b["S0.runs"],n)
    need(len(set(points))==n and points==sorted(points),"duplicate or unordered S0")
    edges=list(struct.iter_unpack("<HHI",b["S5.fields"]))
    need(1<=len(edges)<=MAX_EDGES and len(edges)==n-1==len(m["edges"]),"S5 extent")
    arms=collections.defaultdict(dict)
    for i,(a,z,w) in enumerate(edges):
        need(a!=z and max(a,z)<n and 2<=w<2**31 and support("decimal").independent(points[a],points[z])==w,"bad S5 end or independent metric")
        r=m["edges"][i]
        need(r==dict(slot=i,a=ids[a],b=ids[z],key=f"w{m['way_id']}:n{ids[a]}>n{ids[z]}#1"),"source slot mismatch")
        need(i==0 or edges[i-1][1]==a,"broken source-way continuity")
        arms[a][i]=0;arms[z][i]=1
    need(set(arms)==set(range(n)) and len(arms[edges[0][0]])==len(arms[edges[-1][1]])==1 and all(0<len(a)<=2 for a in arms.values()),"not a simple open chain")
    s=b["S4.fields"];at=0;heads={}
    while at<len(s):
        need(at+3<=len(s),"short sparse S4 header")
        slot,field=struct.unpack_from("<HB",s,at);at+=3;deg=field&15;mask=field>>4
        need(1<=deg<=2 and slot in arms and slot not in heads and mask<2**deg and at+2*deg<=len(s),"invalid S4 arity/side/extent")
        refs=struct.unpack_from("<"+"H"*deg,s,at);at+=2*deg
        need(len(set(refs))==deg and {r:(mask>>j)&1 for j,r in enumerate(refs)}==arms[slot],"S4 and S5 active arms disagree")
        heads[slot]=list(refs)
    omitted={int(k) for k in m["withheld_s4"]}
    need(not(set(heads)&omitted) and sorted(heads)==list(heads) and set(heads)|omitted==set(range(n)), "S4 omissions/coverage")
    return dict(points=points,edges=edges,heads=heads)
def verify(dbfile,directory,way=None):
    d=Path(directory);decoded=read_fields(d);m=json.loads((d/"BUILD.json").read_bytes())
    want,body=compile_fields(dbfile, m["way_id"] if way is None else way)
    need(dump(want)==(d/"BUILD.json").read_bytes() and all((d/k).read_bytes()==v for k,v in body.items()),"source does not reproduce exact edition")
    return dict(status=STATUS,profile=m["profile"],way_id=m["way_id"],geometry_sha256=m["geometry_sha256"],source_sha256=m["source_sha256"],
                points=len(decoded["points"]),edge_fields=len(decoded["edges"]),closed_s4=len(decoded["heads"]),withheld_s4=len(m["withheld_s4"]),artifacts=m["artifacts"],build_sha256=sha(dump(m)),mp0=False)
def build(dbfile,directory,way=None):
    out=Path(directory);need(out.name.endswith(".NON_DRIVABLE") and not out.exists() and not out.is_symlink(),"new .NON_DRIVABLE directory required")
    m,b=compile_fields(dbfile,way)
    with TemporaryDirectory(dir=out.parent,prefix=".native-fields-026-") as tmp:
        stage=Path(tmp)/"staged.NON_DRIVABLE";stage.mkdir()
        for k,v in {**b,"BUILD.json":dump(m)}.items(): (stage/k).write_bytes(v)
        result=verify(dbfile,stage,m["way_id"])
        # Publish the verified complete private directory in one rename. Cooperating builders
        # serialize the existence check on the destination directory, not an empty target.
        fd=os.open(out.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX)
            need(not out.exists() and not out.is_symlink(),"output appeared while building")
            stage.rename(out)
        finally: os.close(fd)
        return result
if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("action",choices=("build","verify"));ap.add_argument("db");ap.add_argument("output");ap.add_argument("--way",type=int)
    args=ap.parse_args()
    try: print(json.dumps((build if args.action=="build" else verify)(args.db,args.output,args.way),sort_keys=True))
    except (OSError,ValueError,sqlite3.Error,KeyError,struct.error) as ex: ap.exit(2,"HELD: "+str(ex)+"\n")
