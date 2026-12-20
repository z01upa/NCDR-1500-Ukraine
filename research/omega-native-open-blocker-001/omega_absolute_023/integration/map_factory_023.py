#!/usr/bin/env python3
"""Streaming source branch of MAP FACTORY v1.4 LAB. No release or media writer."""
from __future__ import annotations
import argparse, contextlib, datetime, hashlib, importlib, importlib.metadata, json, os, platform
from pathlib import Path
from xml.parsers.expat import ExpatError
import sqlite3, sys
from stream_store_023 import (Store,canonical,digest,sha,stream,need,read_bounded,write_atomic,
                              freecheck,blocksize,CHUNK,nop,regular)

HERE = Path(__file__).resolve().parent
VERSION = "1.4.0-LAB"
STATUS = "BLOCKER 001 / NO_GO"
ROLES = "MP0 RT FEA PDX RD CTY RL IOF IL CT CL ZONE.CFG".split()
FROZEN = ("classic","bridges",*(f"{k}-{n}" for k in ("terrace","switchback") for n in (2,3,4)),
          *(f"scale-{n}" for n in (12,32,64,96)))
FIELDS = {"origin","snapshot_utc","license","attribution","coverage","format","sha256"}

def provenance(m):
    need(isinstance(m,dict) and FIELDS<=set(m) and set(m)<=FIELDS|{"retrieved_utc","notes","source_bytes"},"invalid provenance fields")
    for k in ("origin","license","attribution","coverage"):
        need(isinstance(m[k],str) and bool(m[k].strip()),"empty provenance: "+k)
    for k in ("snapshot_utc","retrieved_utc"):
        if m.get(k) is not None:
            v=m[k];need(isinstance(v,str) and v.endswith("Z"),"require UTC date or null")
            datetime.datetime.fromisoformat(v[:-1]+"+00:00")
    need(m["format"] in ("xml","pbf"),"unknown source format")
    sha(m["sha256"]);need(len(canonical(m))<=65536,"provenance metadata bound")
    return m

def lane(directory,name):
    p=HERE.parent/directory
    if str(p) not in sys.path:sys.path.insert(0,str(p))
    m=importlib.import_module(name)
    need(Path(m.__file__).resolve()==p/(name+".py"),"unexpected implementation location")
    return m

def recipe(mod,fmt=None):
    p=Path(mod.__file__).resolve()
    # Every local helper in this stage's source directory is a dependency.
    deps=[p]+([p.parent/"osm_index_023.py"] if p.stem=="road_semantics_023" else [])
    sources={f.name:stream(f)[0] for f in deps}
    v={"sources":sources,"factory":stream(Path(__file__))[0],"store":stream(HERE/"stream_store_023.py")[0],
       "sqlite":sqlite3.sqlite_version,"python":platform.python_version()}
    if fmt=="pbf":v["osmium"]=importlib.metadata.version("osmium")
    return digest(canonical(v))

def dbopen(path):
    return sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro&immutable=1",uri=True)

def validate_m(m):
    need(m["source_layer"]=="IMPORTED_ONLY" and m["release"] is False and not m["oem"]["cold_boot"] and
         not m["native_map_created"] and m["real_s8_emitted"]==0,"unsafe readiness")
    need(set(m["resource_roles"])==set(ROLES),"missing role")
    for row in m["stages"].values():
        sha(row["key"])
        need(all(k in m["objects"] for k in row["names"]),"stage's output not in generation")
    need(m["objects"]["source"]["sha256"]==m["provenance"]["sha256"],"wrong raw input")

def publish(store, source, manifest, *, block=CHUNK,reserve=16<<20,legs=None, hook=nop):
    """Publish an audited source, or retain previous ACTIVE unchanged. Paths are local."""
    blocksize(block);s=Store(store);source=Path(source);m=provenance(manifest)
    need(legs is None or isinstance(legs,list) and len(canonical(legs))<=1<<20,"invalid leg query")
    road=lane("road","osm_index_023");address=lane("resources","address_topology_023")
    sem=lane("road","road_semantics_023")
    nav=lane("navigation","route_control_023") if legs is not None else None
    rebuilt=[];reused=[]
    with s.lock(write=True,create=True),s.transaction() as tmp:
        freecheck(s.root,reserve)
        raw=s.capture(source,m["sha256"],tmp,block,reserve)
        need("source_bytes" not in m or m["source_bytes"]==raw["size"],"declared file size mismatch")
        objects={"source":raw};stages={}
        def stage(name,impl,deps,make):
            key=digest(canonical({"stage":name,"recipe":recipe(impl,m["format"] if name=="road" else None),"dependencies":deps}))
            pointer=s.root/"indexes"/key
            if pointer.is_file():
                # Key alone does not authenticate a cache record: also check sealed manifest and bytes.
                try:
                    gen,old=s.generation(read_bounded(pointer,66).decode().strip(),verify=False)
                    validate_m(old);row=old["stages"][name]
                    need(row["key"]==key,"foreign cache key")
                    hit={n:old["objects"][n] for n in row["names"]}
                    for rec in hit.values():s.checked(rec,block)
                except (ValueError,KeyError,UnicodeError,FileNotFoundError):
                    # A bad hint is not a reusable result. Recompute, never accept stale bytes.
                    pass
                else:
                    objects.update(hit);stages[name]=row;reused.append(name);return
            outputs=make()
            for label,p in outputs.items():
                h,n=stream(p,block=block);objects[label]=s.install(p,h,n,block=block)
            stages[name]={"key":key,"names":sorted(outputs)};rebuilt.append(name)
        def jsonout(name,data):
            p=tmp/name
            with p.open("xb") as f:
                for fragment in json.JSONEncoder(ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).iterencode(data):
                    f.write(fragment.encode("utf-8"))
                f.write(b"\n"); f.flush();os.fsync(f.fileno())
            return p
        def index():
            src=tmp/("input.osm.pbf" if m["format"]=="pbf" else "input.osm")
            os.link(s.object(raw["sha256"]),src);db=tmp/"road.sqlite"
            result=road.build_index(src,db,format=m["format"],expected_sha256=m["sha256"],chunk_size=block)
            need(result["source_sha256"]==raw["sha256"],"road importer reported another source")
            with contextlib.closing(dbopen(db)) as conn:
                need(conn.execute("PRAGMA quick_check").fetchone()==("ok",),"bad road database")
            need(not any(db.with_name(db.name+x).exists() for x in ("-wal","-journal")),"unsealed SQLite")
            return {"index":db,"road_report":jsonout("road.json",result)}
        stage("road",road,[raw["sha256"],m["format"]],index); hook("after_index")
        db=s.object(objects["index"]["sha256"])
        def semantics():
            v=sem.audit(db)
            need(v["real_permissions"]==0 and not v["real_mp0_emitted"],"unexpected inferred road permission")
            return {"road_semantics":jsonout("semantics.json",v)}
        stage("semantics",sem,[objects["index"]["sha256"]],semantics)
        def addresses():
            a=address.audit_index(db)
            need(a["real_s8_written"]==0 and not a["road_navigation_accepted"],"unsafe address promotion")
            return {"address_report":jsonout("address.json",a)}
        stage("addresses",address,[objects["index"]["sha256"]],addresses)
        if legs is not None:
            def route():
                with contextlib.closing(dbopen(db)) as conn:
                    result=nav.inspect_sequence(conn,legs)
                need(result["grants_road_permission"] is False and result["native_route"] is False,"unexpected route permission")
                return {"query":jsonout("legs.json",legs),"route_report":jsonout("route.json",result)}
            stage("route",nav,[objects["index"]["sha256"],digest(canonical(legs))],route)
        result={"schema":"omega023-stream-generation-v1","version":VERSION,"status":STATUS,"provenance":m,
                "objects":objects,"stages":stages,"source_layer":"IMPORTED_ONLY","release":False,"native_map_created":False,
                "real_s8_emitted":0,"companion_typ":"NOT_EMITTED_FOR_REAL_SOURCE",
                "resource_roles":{k:("AUTHOR_SEMANTICS_UNRESOLVED" if k=="ZONE.CFG" else "NOT_EMITTED_FOR_REAL_SOURCE") for k in ROLES},
                "oem":{"cold_boot":False,"w32a":False,"native_rom_bytes":None,"cdfs":False,"data_manager":False,"atlas":False,"route_calculation":False,"physical_acceptance":False}}
        validate_m(result);body=canonical(result);gid=digest(body)
        path=s.root/"generations"/gid
        if not path.exists():write_atomic(path,body)
        else:need(read_bounded(path)==body,"corrupt generation")
        freecheck(s.root,reserve);hook("before_active")
        for row in stages.values():write_atomic(s.root/"indexes"/row["key"],(gid+"\n").encode())
        write_atomic(s.root/"ACTIVE",(gid+"\n").encode())
        return {"generation":gid,"rebuilt":rebuilt,"reused":reused,"objects":objects,"status":STATUS}

def verify(store,generation=None,*,block=CHUNK):
    s=Store(store)
    with s.lock():
        gid,m=s.generation(generation,block=block);validate_m(m)
        with contextlib.closing(dbopen(s.object(m["objects"]["index"]["sha256"]))) as conn:
            need(conn.execute("PRAGMA quick_check").fetchone()==("ok",),"SQLite integrity failed")
        return {"generation":gid,"manifest":m,"all_objects_rehashed":True}

def compare(store,left,right):
    """Scan sorted SQLite rows in lockstep, matching stable type+ID and ordered reference rows.
    Missing objects are relative to the two supplied extracts, not claims of global deletion."""
    s=Store(store); counts={}
    def tally(k):counts[k]=counts.get(k,0)+1
    def merge(A,B,n,entity,fn):
        a=next(A,None);b=next(B,None)
        while a is not None or b is not None:
            if b is None or (a is not None and a[:n]<b[:n]):
                tally(entity+"_only_left"); a=next(A,None)
            elif a is None or b[:n]<a[:n]:
                tally(entity+"_only_right"); b=next(B,None)
            else:
                if a!=b:fn(a,b)
                a=next(A,None); b=next(B,None)
    with s.lock(),contextlib.ExitStack() as e:
        dbs=[]
        for g in (left,right):
            _,m=s.generation(g);validate_m(m)
            dbs.append(e.enter_context(contextlib.closing(dbopen(s.object(m["objects"]["index"]["sha256"])))))
        cols=[x[1] for x in dbs[0].execute("pragma table_info(objects)")]
        allowed={"lat","lon","lat_e7","lon_e7","lat_nd","lon_nd","lat_e9","lon_e9"}
        coords=[x for x in cols if x in allowed]
        selected=["kind","id","tags"]+coords
        sql="SELECT "+",".join(selected)+" FROM objects ORDER BY kind,id"
        def objects(a,b):
            t,u=json.loads(a[2]),json.loads(b[2])
            if t!=u:
                tally("objects_tags_changed")
                if set(t)-set(u):tally("objects_lost_tag_keys")
            if a[3:]!=b[3:]:tally("objects_coordinates_changed")
        merge(*(iter(c.execute(sql)) for c in dbs),2,"objects",objects)
        sql="SELECT owner_kind,owner_id,ordinal,target_kind,target_id,role FROM refs ORDER BY owner_kind,owner_id,ordinal"
        merge(*(iter(c.execute(sql)) for c in dbs),3,"ordered_refs",lambda a,b:tally("ordered_refs_changed"))
    return {"left":left,"right":right,"counts":dict(sorted(counts.items())),"coordinate_columns":coords,
            "chronological_order_asserted":False,"release":False}

def cli(argv=None):
    p=argparse.ArgumentParser(description=__doc__); sub=p.add_subparsers(dest="op",required=True)
    b=sub.add_parser("build")
    b.add_argument("--source",required=True,type=Path);b.add_argument("--manifest",required=True,type=Path)
    b.add_argument("--reserve",default=16<<20,type=int);b.add_argument("--legs",type=Path)
    v=sub.add_parser("verify");v.add_argument("--generation")
    d=sub.add_parser("diff"); d.add_argument("left");d.add_argument("right")
    r=sub.add_parser("recover");r.add_argument("--apply",action="store_true")
    for q in (b,v,r,d):q.add_argument("--store",required=True,type=Path)
    for q in (b,v):q.add_argument("--block",type=int,default=CHUNK)
    sub.add_parser("profiles");sub.add_parser("release-guard")
    l=sub.add_parser("lab");l.add_argument("--base21",required=True,type=Path); l.add_argument("args",nargs=argparse.REMAINDER)
    a=p.parse_args(argv)
    if a.op=="build":
        result=publish(a.store,a.source,json.loads(read_bounded(a.manifest)),block=a.block,reserve=a.reserve,
                       legs=json.loads(read_bounded(a.legs)) if a.legs else None)
    elif a.op=="verify":result=verify(a.store,a.generation,block=a.block)
    elif a.op=="diff":result=compare(a.store,a.left,a.right)
    elif a.op=="recover":result=Store(a.store).recover(a.apply)
    elif a.op=="release-guard":result={"status":STATUS,"iso":False,"driving":False}
    elif a.op=="lab":
        prev=HERE.parent.parent/"omega_absolute_022/integration/map_factory_022.py"
        import subprocess
        return subprocess.call([sys.executable,"-B",str(prev),"--base21",str(a.base21),"lab",*a.args])
    else:result={"version":VERSION,"frozen_fictional_profiles":list(FROZEN),"source_generations_are_maps":False}
    sys.stdout.buffer.write(canonical(result));return 3 if a.op=="release-guard" else 0
if __name__=="__main__":
    try:sys.exit(cli())
    except (OSError,ValueError,RuntimeError,ImportError,KeyError,TypeError,sqlite3.Error,ExpatError) as ex:
        print("refused: "+str(ex),file=sys.stderr);sys.exit(2)

