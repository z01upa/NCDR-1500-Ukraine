"""Build/open an edition-bound, detached map-format sample. Never constructs installation media.

Python 3.11+ / Linux. See MASTER-REPRODUCE.md. The input is verified against
the O25 measurement, not a pin obtained from the same directory as a result.
"""
import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile

LANES = Path(__file__).resolve().parent.parent
BASE = Path(os.environ.get("OMEGA_BASE", LANES.parents[2])).resolve()
O25 = BASE / "research/omega-native-open-blocker-001/omega_absolute_025"
ANCHORS = {
    "geometry/REGIONAL-BUILD-RECEIPTS.json": "ec5405e813791328a55c2169d229403a1a41aaefd71a67621be770701c888236",
    "geometry/H26-TWIN-BUILDS.json": "3884bd88deaaa27c99d7191130386ea4083fa5a0844e0f3b141fd6109fe3f58d",
    "master/ACCEPTANCE-MASTER.json": "ce16acd98293f32be9a273657b8a3930ea5b025061af3ecd56e83e16e970dd94",
}
STATUS = "BLOCKER 001 / NO_GO"
FILES = "OFFLINE-EDITION.json"
CONTROL = "CONTROL-026.json"
LANE = {
    "geometry":"geometry/native_fields_026.py",
    "resources":"resources/resource_terms_026.py",
    "navigation":"navigation/road_strokes.py",
}
DOMAINS = {"geometry":"fields.NON_DRIVABLE","resources":"search.NON_DRIVABLE","navigation":"strokes.NON_DRIVABLE"}
NO = dict(complete_MP0=False,complete_FEA=False,real_S8=0,native_route=False,native_Atlas=False,
          live_W32A=False,native_rom_bytes=None,installable=False,driving=False,release=False)

def expect(cond,why):
    if not cond:
        raise ValueError(why)

def canonical(v):
    return (json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False)+"\n").encode()

def digest(b):
    return hashlib.sha256(b).hexdigest()

def filehash(p):
    with Path(p).open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()

def anchors():
    for p,h in ANCHORS.items():
        expect(filehash(O25/p)==h,"modified historical receipt "+p)
    return {p:json.loads((O25/p).read_bytes()) for p in ANCHORS}

def gateguard():
    m=anchors()["master/ACCEPTANCE-MASTER.json"]
    expect(m["release"] is False and m["iso"] is False and m["driving"] is False and
           len(m["gates"])==31 and {c["former_gate"] for c in m["historical_crosswalk"]}==set(range(1,18)) and
           all(v["previous_status"]==v["current_status"] for v in m["gates"].values()) and
           m["physical_gates_confirmed"]==m["new_full_gates"]==0,"acceptance state changed")
    return {"status":STATUS,"acceptance_025_sha256":ANCHORS["master/ACCEPTANCE-MASTER.json"],"gates":31,
            "historical_gates":17,"new_gate_promotions":[],"lab_scope_only":True,**NO}

def source(geom):
    p=Path(geom).resolve(strict=True)
    expect(not any(Path(str(p)+ext).exists() for ext in ("-wal","-shm","-journal")),"unsealed SQLite inputs")
    pin=filehash(p)
    for ref,doc in anchors().items():
        if not ref.startswith("geometry/"):continue
        for profile,r in doc.items():
            twins=r["runs"]
            if r["exact_twins"] is True and len(twins)>=2 and all(z["sqlite_sha256"]==pin for z in twins):
                v=twins[0]["verify"]
                expect(v["disposition"]=="LAB_NON_DRIVABLE_NOT_MP0" and not v["mp0_emitted"] and
                       not v["native_permissions"],"unqualified historical disposition")
                return {"profile":profile,"geometry_db_sha256":pin,"geometry_logical_sha256":v["geometry_sha256"],
                        "source_sha256":v["source_sha256"],"reference":ref,"reference_sha256":ANCHORS[ref],
                        "attribution":v["attribution"]}
    raise ValueError("input is not an exact independently qualified O25 neutral geometry database")

def run(name,*args):
    script=LANES/LANE[name]
    env=dict(os.environ,PYTHONDONTWRITEBYTECODE="1",OMEGA_BASE=str(BASE),OMEGA026_BASE=str(BASE))
    proc=subprocess.run([sys.executable,"-B",str(script),*map(str,args)],capture_output=True,env=env)
    if proc.returncode:
        raise RuntimeError(name+" "+str(args[0])+": "+proc.stderr.decode(errors="replace").strip()[-1800:])
    return json.loads(proc.stdout)

def snapshot(root):
    # Only our three bounded output subdirectories and the control record.
    root=Path(root)
    expect(root.is_dir() and not root.is_symlink(),"invalid result directory")
    expected=set(DOMAINS.values())|{CONTROL}
    actual={p.name for p in root.iterdir()}-{FILES}
    expect(actual==expected,"unexpected or missing top-level bundle items")
    result={CONTROL:root/CONTROL}
    for n in sorted(DOMAINS.values()):
        d=root/n
        expect(d.is_dir() and not d.is_symlink(),"invalid lane root")
        found=0
        for p in sorted(d.rglob("*")):
            expect(not p.is_symlink(),"symbolic link in authored generation")
            if p.is_dir():continue
            expect(p.is_file(),"not a regular artifact")
            s=p.relative_to(root).as_posix();parts=s.split("/")
            expect(all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,159}",i) for i in parts),"invalid resource name")
            expect(p.suffix.lower() not in {".iso",".img",".mp0",".fea"},"installation-shaped product not permitted")
            result[s]=p;found+=1
        expect(found>0,"empty compiled domain "+n)
    expect(len(result)<100000 and result[CONTROL].is_file() and not result[CONTROL].is_symlink(),"invalid control")
    return result

def artifact_key(path):
    return "f-"+digest(path.encode()) # registry is bijective, independent of enumeration order

def edition(root,src,way):
    objs=snapshot(root)
    rows=[{"key":artifact_key(n),"path":n,"size":p.stat().st_size,"sha256":filehash(p)} for n,p in sorted(objs.items())]
    expect(len({x["key"] for x in rows})==len(rows),"path-key collision")
    return {"schema":"ncdr.offline-edition/1","edition":"lab026-"+src["profile"]+"-"+str(way),
            "kind":"authored-lab","files":rows}

def load_catalog():
    os.environ.setdefault("NCDR_PROVIDER_BASE",str(O25/"provider"))
    p=LANES/"provider/catalog_provider.py"
    sys.path.insert(0,str(p.parent))
    try:
        name="o26_format_catalog"
        spec=importlib.util.spec_from_file_location(name,p);m=importlib.util.module_from_spec(spec)
        sys.modules[name]=m;spec.loader.exec_module(m)
        return m.Catalog
    finally:
        sys.path.pop(0)

def verify_catalog(root,pin,expected,view):
    path=root/FILES
    expect(not path.is_symlink() and path.is_file() and filehash(path)==pin,"wrong external edition pin")
    expect(path.read_bytes()==canonical(expected),"actual files, sizes, or declared edition differ")
    stream=hashlib.sha256()
    with load_catalog().directory(root,path,pin) as catalog:
        seen={}
        def walk(prefix):
            for ent in catalog.listdir(prefix):
                path=(prefix+"/" if prefix else "")+ent["name"]
                if ent["type"]=="directory":walk(path)
                else:seen[path]=(ent["key"],ent["size"])
        walk("")
        expect(seen=={x["path"]:(x["key"],x["size"]) for x in expected["files"]},"catalog traversal disagreement")
        for x in expected["files"]:
            token=catalog.bind(x["key"])
            with catalog.open(token) as h:
                hsum=hashlib.sha256();length=x["size"]
                # Read complete content from the provider, then re-read boundary spans independently.
                target=Path(view)/x["path"]
                target.parent.mkdir(exist_ok=True,parents=True)
                with target.open("xb") as v:
                    while h.tell()<length:
                        b=h.read(min(65536,length-h.tell()));expect(b,"early EOF");hsum.update(b);v.write(b)
                expect(h.tell()==length and not h.read(1) and hsum.hexdigest()==x["sha256"],"catalog disagreement")
                n=min(7,length)
                pieces=h.windows([(length-n,n),(0,n)])
                with (root/x["path"]).open("rb") as raw:
                    first=raw.read(n);raw.seek(length-n);last=raw.read(n)
                expect(list(pieces)==[last,first] and h.tell()==length,"bounded catalog views disagree")
            stream.update(canonical([x["path"],length,hsum.hexdigest()]))
    return {"files":len(expected["files"]),"bytes":sum(r["size"] for r in expected["files"]),
            "streams_sha256":stream.hexdigest(),"all_bytes_verified":True,"range_order_and_cursor_verified":True}

def rename_new(src,dst):
    # Atomic no-replace directory publication: two callers cannot overwrite each other.
    libc=ctypes.CDLL(None,use_errno=True)
    if not hasattr(libc,"renameat2"): raise RuntimeError("Linux renameat2 required")
    if libc.renameat2(-100,os.fsencode(src),-100,os.fsencode(dst),1):
        n=ctypes.get_errno();raise OSError(n,os.strerror(n),dst)

def safe_output(p):
    p=Path(p).absolute()
    expect(p.name.endswith(".NON_DRIVABLE") and p.parent.resolve(strict=True)==p.parent,
           "expected private, non-symlink parent and an output name ending in .NON_DRIVABLE")
    return p

def recipe():
    names=list(LANE.values())+["navigation/read_strokes.py","provider/catalog_provider.py","master/format_factory_026.py"]
    return {n:filehash(LANES/n) for n in sorted(names)}

def control(src,way):
    return {"schema":"omega026-detached-format-control/v1","source":src,"way":way,
            "execution":"authored LAB wire fragments, not an edition accepted by Siemens",
            "recipe_sha256":recipe(),"baseline_commit":"733822af890e0636ee65020ea46c6a6c63a920cf","guard":gateguard()}

def source_way(geo,way):
    # Do not mistake text equality or geometric coincidence for OSM object identity.
    from contextlib import closing
    with closing(sqlite3.connect(Path(geo).resolve().as_uri()+"?mode=ro&immutable=1",uri=True)) as db:
        row=db.execute("SELECT name,tags FROM ways WHERE id=?",(way,)).fetchone()
        expect(row is not None,"selected way is absent from source")
        edges=list(db.execute("SELECT ordinal,key,a,b FROM segments WHERE way_id=? ORDER BY ordinal",(way,)))
        expect(bool(edges) and [e[0] for e in edges]==list(range(len(edges))),"missing/ambiguous source segments")
        return {"segments":len(edges),"ordered_keys_sha256":digest(canonical([list(e) for e in edges])),
                "ordered_edges":edges,"source_tags":json.loads(row[1])}

def crosscheck(geo,view,way):
    # All filenames in view came from Catalog.open(edition-bound Binding).
    fields,terms,strokes=(view/DOMAINS[k] for k in ("geometry","resources","navigation"))
    run("geometry","verify",geo,fields,"--way",way)
    run("resources","verify",geo,terms)
    run("navigation","verify",geo,strokes,"--way",way,"--expect-sha",filehash(geo))
    correlation=run("navigation","correlate",geo,strokes,fields,"--way",way,"--expect-sha",filehash(geo))
    src=source_way(geo,way)
    obj=json.loads((fields/"BUILD.json").read_bytes())
    links=[(e["key"],e["a"],e["b"]) for e in obj["edges"]]
    expect(links==[e[1:] for e in src["ordered_edges"]],"field manifest and exact source way disagree")
    # lookup-way traverses separately read physical term tries + dedicated LAB postings.
    lookup=run("resources","lookup-way",terms,way)
    expect(lookup["way_id"]==way and not lookup["route_target"] and not lookup["whole_wire_resource"] and
           all(src["source_tags"].get(a["field"])==a["original"] for a in lookup["aliases"]),"postings contradict source way")
    results={}
    for k in sorted({a["key"] for a in lookup["aliases"] if a["key"]}):
        actual=run("resources","query",terms,k,"--exact","--limit","1000")
        match=[r for r in actual["results"] if r["way_id"]==way]
        expect(match or actual["truncated"],"physical exact lookup omits source way")
        results[k]={"lexical_slots":sorted(set(r["lexical_slot"] for r in match)),
                    "selected_way_in_search_page":bool(match),"posting_count":actual["matches"],
                    "truncated":actual["truncated"]}
    expect((correlation["physical_slots"],correlation["oriented_matches"])==(src["segments"],src["segments"]) and
           not correlation["road_permissions"] and not correlation["native_atlas"] and not correlation["full_mp0"],
           "physical correlation incomplete or promoted")
    return {"exact_name_queries":results,"way":way,"source_segments":src["segments"],"source_order_sha256":src["ordered_keys_sha256"],
            "fields_source_keys_checked":len(links),"graphic_physical_join":correlation,
            "term_lookup":lookup,"real_source_record_checked":True,"source_tags_sha256":digest(canonical(src["source_tags"]))}

def open_generation(geom,out,pin):
    geom=Path(geom).resolve(strict=True);out=safe_output(out);src=source(geom)
    expect(re.fullmatch(r"[0-9a-f]{64}",pin or "") is not None,"full separate edition SHA-256 required")
    # Evaluate no lane code based on the result's control metadata before the externally supplied pin.
    ep=out/FILES
    expect(not ep.is_symlink() and ep.is_file() and ep.stat().st_size<=4<<20 and filehash(ep)==pin,"wrong edition digest")
    m=json.loads(ep.read_bytes())
    ctr=[x for x in m["files"] if x["path"]==CONTROL]
    expect(len(ctr)==1 and ctr[0]["size"]<65536 and not (out/CONTROL).is_symlink() and
           filehash(out/CONTROL)==ctr[0]["sha256"],"unbound control")
    c=json.loads((out/CONTROL).read_bytes());way=c["way"]
    expect(type(way) is int and way>0 and c==control(src,way),"source, compiler, or acceptance contract mismatch")
    expected=edition(out,src,way)
    with tempfile.TemporaryDirectory(prefix="map026-reader-") as t:
        view=Path(t)
        streams=verify_catalog(out,pin,expected,view)
        cross=crosscheck(geom,view,way)
    expect(filehash(geom)==src["geometry_db_sha256"],"geometry changed during read")
    return {"schema":"omega026-detached-edition-readback/v1","edition_sha256":pin,
            "source":src,"readback":streams,"crosscheck":cross,"guard":gateguard()}

def build(geom,out,way):
    out=safe_output(out);geom=Path(geom).resolve(strict=True)
    expect(type(way) is int and 0<way<2**63,"valid numeric OSM way ID required")
    expect(not os.path.lexists(out),"refuse to replace an existing generation")
    src=source(geom);source_way(geom,way)
    with tempfile.TemporaryDirectory(dir=out.parent,prefix=".o26-build-") as tmp:
        work=Path(tmp)/"generation.NON_DRIVABLE";work.mkdir()
        run("geometry","build",geom,work/DOMAINS["geometry"],"--way",way)
        run("resources","build",geom,work/DOMAINS["resources"])
        run("navigation","build",geom,work/DOMAINS["navigation"],"--way",way,"--expect-sha",src["geometry_db_sha256"])
        (work/CONTROL).write_bytes(canonical(control(src,way)))
        ep=work/FILES;ep.write_bytes(canonical(edition(work,src,way)))
        result=open_generation(geom,work,filehash(ep))
        # Commit only a fully readable, cross-checked edition. Never modify old output.
        rename_new(work,out)
    return result

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="cmd",required=True)
    b=sub.add_parser("compile");b.add_argument("geometry",type=Path);b.add_argument("new_generation",type=Path);b.add_argument("--way",type=int,required=True)
    v=sub.add_parser("open");v.add_argument("geometry",type=Path);v.add_argument("generation",type=Path);v.add_argument("--edition-sha256",required=True)
    sub.add_parser("release-guard")
    a=p.parse_args(argv)
    if a.cmd=="compile": r=build(a.geometry,a.new_generation,a.way)
    elif a.cmd=="open": r=open_generation(a.geometry,a.generation,a.edition_sha256)
    else:r=gateguard()
    print(json.dumps(r,sort_keys=True,ensure_ascii=False))
    return 3 if a.cmd=="release-guard" else 0

if __name__=="__main__":
    try: sys.exit(main())
    except (OSError,KeyError,RuntimeError,ValueError) as e:
        print("REFUSED:",e,file=sys.stderr);sys.exit(2)
