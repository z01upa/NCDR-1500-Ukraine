"""Reader independent of the graph writer. Re-read the exact XML, and optionally bind frozen MF005 MP0."""
from __future__ import annotations
import argparse
from collections import Counter
from contextlib import closing
from decimal import Decimal
import hashlib
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
import shutil
import tempfile
from pathlib import Path
import sqlite3
import sys
from xml.etree.ElementTree import iterparse

SCHEMA="omega006-civil-road-ir-v1"
ROOT="research/omega-native-open-blocker-001"
PIN_READER='789cb372498d32c882e79f2c397754ef1838afc3286350e1f1ac6d76a191fab0'
MF5="d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
EXACT_XML="a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741"
ELIGIBLE=set("residential unclassified service living_street road motorway trunk primary secondary tertiary motorway_link trunk_link primary_link secondary_link tertiary_link".split())

def check(ok,message):
    if not ok:
        raise ValueError(message)

def dj(b):
    return json.dumps(b,ensure_ascii=True,sort_keys=True,separators=(",",":"),allow_nan=False).encode("ascii")

def file_sha(p):
    check(p.is_file() and not p.is_symlink(),"expected regular local file")
    with p.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()

def read_source(path,expected, box):
    """Second XML implementation (ElementTree plus Decimal), exact hash checked before parse."""
    check(file_sha(path)==expected,"not the receipt's exact XML")
    points,ways,rels={},{},{}
    # Don't hand a DTD to the secondary reader, also under an externally supplied pin.
    with path.open("rb") as handle:
        last=b""
        for chunk in iter(lambda: handle.read(1 << 20),b""):
            word=last+chunk
            check(b"\x00" not in word and b"<!" not in word.replace(b"<!--",b""),
                  "independent reader expects UTF-8 OSM XML with no declarations beyond comments")
            last=word[-2:]
        handle.seek(0)
        iterator=iterparse(handle,events=("start","end"))
        _,root=next(iterator)
        check(root.tag=="osm" and root.get("version")=="0.6","OSM snapshot header")
        depth=1
        for event,x in iterator:
            if event=="start":
                depth+=1
                continue
            if depth==2:
                if x.tag=="node":
                    ident=int(x.get("id"))
                    check(ident not in points,"duplicate OSM node")
                    points[ident]=(int(x.get("version","0")),
                                   int(Decimal(x.get("lon"))*10_000_000),
                                   int(Decimal(x.get("lat"))*10_000_000))
                elif x.tag=="way":
                    tags={t.get("k"):t.get("v") for t in x.findall("tag")}
                    if "highway" in tags:
                        ident=int(x.get("id"))
                        check(ident not in ways,"duplicate OSM highway way")
                        ways[ident]=(int(x.get("version","0")), tags,
                                    tuple(int(nd.get("ref")) for nd in x.findall("nd")))
                elif x.tag=="relation":
                    tags={t.get("k"):t.get("v") for t in x.findall("tag")}
                    t=tags.get("type","")
                    if t=="restriction" or t.startswith("restriction:"):
                        ident=int(x.get("id"))
                        check(ident not in rels,"duplicate OSM restriction")
                        data={k:v for k,v in tags.items() if k=="except" or
                              k=="restriction" or k.startswith("restriction:")}
                        rels[ident]=(int(x.get("version","0")),t,data,
                                    tuple((m.get("type"),int(m.get("ref")),m.get("role"))
                                          for m in x.findall("member")))
                root.remove(x)
            depth-=1
    check(file_sha(path)==expected,"XML changed during independent parse")
    return points,ways,rels


def geometry(a,b,points,klass,is_area,box):
    if a not in points or b not in points:
        return "missing_endpoints"
    if a==b:
        return "same_source_node"
    x=points[a][1:]
    y=points[b][1:]
    if x==y:
        return "coincident_distinct_nodes"
    mx=tuple(round(Decimal(t)/100) for t in x)
    my=tuple(round(Decimal(t)/100) for t in y)
    if mx==my:
        return "collapsed_on_1e5_grid"
    if is_area:
        return "area_not_admitted"
    if klass not in ELIGIBLE:
        return "class_not_admitted"
    if box is not None and not all(box[0]<=pt[0]<=box[2] and box[1]<=pt[1]<=box[3]
                                    for pt in (x,y)):
        return "outside_two_endpoint_window"
    return "two_typed_endpoints"


def layout(db, source, receipt):
    check(db.execute("PRAGMA quick_check").fetchall()==[("ok",)], "damaged road IR")
    meta=dict(db.execute("SELECT k,v FROM meta"))
    m=json.loads(meta["source"])
    check(meta["schema"]==SCHEMA and receipt["schema"]==SCHEMA and receipt["source"]==m and
          m["bytes"]==source.stat().st_size, "input manifest lineage")
    box=m["window_e7"]
    points,ways,rels=read_source(source,m["osm_sha256"],box)
    check(dict((n,(v,x,y)) for n,v,x,y in db.execute("SELECT id,ver,x,y FROM n"))==points,
          "node IDs, versions, positions mismatch")
    check(dict((w,(v,c)) for w,v,c in db.execute("SELECT id,ver,class FROM w"))==
          {w:(v,t["highway"]) for w,(v,t,_) in ways.items()}, "way IDs, versions, class mismatch")
    qs=db.execute("SELECT w,i,n FROM seq ORDER BY w,i")
    want=((w,i,n) for w,x in sorted(ways.items()) for i,n in enumerate(x[2]))
    check(all(got==expected for got,expected in zip(qs,want,strict=True)),"way vertex order changed")
    want=((w,i,a,b,geometry(a,b,points,t["highway"],t.get("area")=="yes",box))
          for w,(_,t,ns) in sorted(ways.items()) for i,(a,b) in enumerate(zip(ns,ns[1:])))
    edge_hash=hashlib.sha256()
    counts=Counter()
    want_ports=Counter()
    for g,expected in zip(db.execute("SELECT w,i,a,b,geometry FROM e ORDER BY w,i"),want,strict=True):
        check(g==expected,"source-endpoint/geometry decision disagreement")
        w,i,a,b,status=g
        if status=="two_typed_endpoints":
            want_ports[a]+=1; want_ports[b]+=1
        counts[status]+=1
        edge_hash.update(dj(g)+b"\n")
    check(dict(counts)==receipt["geometry_counts"] and
          edge_hash.hexdigest()==receipt["tables"]["e"]["logical_sha256"],"independent edge receipt")
    checked_ports=Counter()
    for n,w,i,side,status,a,b in db.execute("""SELECT p.n,p.w,p.i,p.side,e.geometry,e.a,e.b
                     FROM port p LEFT JOIN e ON p.w=e.w AND p.i=e.i ORDER BY p.n,p.w,p.i,p.side"""):
        check(side in (0,1) and status=="two_typed_endpoints" and n==(a,b)[side],
              "typed incidence disconnected or merged")
        checked_ports[n]+=1
    check(want_ports==checked_ports,"missing incidence ports")
    seen=set()
    witnessed=Counter()
    for r,v,kind,t,stable,steps in db.execute("""SELECT r.id,r.ver,r.kind,r.tags,d.compatible,d.steps
                                                 FROM r LEFT JOIN decision d ON d.r=r.id"""):
        check(r in rels and stable in (0,1,2),"missing or invalid relation decision")
        rv,rkind,rt,members=rels[r]
        check((v,kind,json.loads(t))==(rv,rkind,rt) and tuple(db.execute(
              "SELECT kind,ref,role FROM member WHERE r=? ORDER BY i",(r,)))==members,
              "restriction roles, order, IDs or tags changed")
        seen.add(r)
        path=json.loads(steps)
        if stable==1:
            check(len(path)>=2 and all(x[-1]==y[-2] for x,y in zip(path,path[1:])),
                  "witness is not contiguous by actual OSM node ID")
            check({w for typ,w,role in members if role=="from"}=={path[0][0]} and
                  {w for typ,w,role in members if role=="to"}=={path[-1][0]},
                  "from/to orientation not preserved")
            via=[(t,j) for t,j,k in members if k=="via"]
            if via and via[0][0]=="node":
                check(len(path)==2 and via==[("node",path[0][-1])],"wrong junction node")
                witnessed["via_node"]+=1
            else:
                internal=[]
                for w,i,sign,a,b in path[1:-1]:
                    if not internal or internal[-1]!=("way",w):
                        internal.append(("way",w))
                check(internal==via, "via-way member order changed")
                witnessed["via_way"]+=1
            for w,i,sign,a,b in path:
                check(sign in (-1,1) and
                      (a,b)==ways[w][2][i:i+2][::sign] and
                      geometry(a,b,points,ways[w][1]["highway"],ways[w][1].get("area")=="yes",box)
                          =="two_typed_endpoints","witness step not an eligible directed original occurrence")
        else:
            check(path==[],"ambiguous or unresolved decision emitted an arbitrary witness")
    check(seen==rels.keys() and db.execute("SELECT count(*) FROM decision").fetchone()[0]==len(rels)
          and not db.execute("SELECT 1 FROM member WHERE r NOT IN (SELECT id FROM r) LIMIT 1").fetchone(),
          "whole relation table coverage")
    return points,{"nodes":len(points),"highway_ways":len(ways),"restriction_relations":len(rels),
                   "two_typed_source_endpoint_ports":sum(checked_ports.values()),
                   "resolved_topological_witnesses":dict(witnessed),
                   "edge_counts":dict(counts),"edge_sha256":edge_hash.hexdigest()}


def mp0_reader(repo):
    p=repo/ROOT/"omega_absolute_005/mp0_full_readback.py"
    check(file_sha(p)==PIN_READER,"wrong independent MF005 helper version")
    s=spec_from_file_location("_mf6_frozen_mp0_readback",p)
    m=module_from_spec(s)
    sys.modules[s.name]=m
    s.loader.exec_module(m)
    return m


def graph_binding(db, points, repo, candidate, archive, private_binding=None):
    f=mp0_reader(repo)
    blob,_=f.regular(candidate,f.SIZE)
    check(f.digest(blob)==MF5==f.CANDIDATE, "exact full detached MF005 candidate required")
    p=f.parse_wire(blob)
    bind,_=f.audit_rebind(archive,p,blob)
    m,_,raw,_,_,_=f.archive_inputs(archive)
    cross=f.json_strict(raw)["records"]
    parcels=p[0]
    mapping={}
    d=hashlib.sha256()
    mapped=Counter()
    data=bytearray() if private_binding is not None else None
    for w,i,a,b,orientation,h0,h1,copies in cross:
        row=db.execute("""SELECT w.ver,e.a,e.b,e.geometry,w.class FROM e JOIN w ON e.w=w.id
                           WHERE e.w=? AND e.i=?""",(w,i)).fetchone()
        check(row is not None and row[1:3]==(a,b) and orientation==(a<b),
              "crosswalk occurrence missing or wrong order in source")
        check((w,i) not in mapping and points.get(a) and points.get(b),"duplicate occurrence or missing exact node")
        for node,(parcel,ordinal) in zip(sorted((a,b)),(h0,h1),strict=True):
            coords=tuple(round(Decimal(x)/100) for x in points[node][1:])
            check(coords==parcels[parcel].position[ordinal],"raw XML position differs from S4 wire anchor")
        mapping[w,i]=row[0],orientation,copies
        mapped[(row[3],row[4])]+=1
        line=dj([w,row[0],i,a,b,orientation,h0,h1,copies])+b"\n"
        d.update(line)
        if data is not None:
            data.extend(line)
    qualified=set(db.execute("SELECT w,i FROM e WHERE geometry='two_typed_endpoints'"))
    check(mapping.keys()==qualified, "eligible source occurrence set differs from the frozen MP0")
    rd=hashlib.sha256()
    n=Counter()
    turn_data=bytearray() if private_binding is not None else None
    for r,steps,val,scope in db.execute("""SELECT r,steps,val,scope FROM decision
                                           WHERE compatible=1 ORDER BY r"""):
        path=json.loads(steps)
        if not all((w,i) in mapping for w,i,_,_,_ in path):
            n["one_or_more_source_occurrences_not_in_mf005"]+=1
            continue
        physical=[]
        for w,i,sign,a,b in path:
            revision,orientation,copies=mapping[w,i]
            # This is traversal direction *relative to stored order*, not a Siemens access bit.
            direction_in_s5=sign if orientation else -sign
            physical.append([w,revision,i,sign,direction_in_s5,[[p,k] for p,k,_,_ in copies]])
        n["all_occurrences_resolved_with_all_physical_copies"]+=1
        if any(len(s[-1])==2 for s in physical):
            n["path_incident_to_interparcel_copy"]+=1
        line=dj([r,val,scope,physical])+b"\n"
        rd.update(line)
        if turn_data is not None:
            turn_data.extend(line)
    if private_binding is not None:
        install_private_binding(private_binding, data, turn_data, d.hexdigest(), rd.hexdigest())
    # Public receipt aggregates only. The optional two NDJSON files are private.
    return {"exact_full_mf005_mp0_sha256":MF5,
            "unchanged_wire_graph_and_counts":bind["counts"],
            "physical_s5_fingerprint":f.S5_WORDS,
            "original_source_sha256":m["exact_source_sha256"],
            "frozen_crosswalk_sha256":f.digest(raw),
            "occurrence_typed_binding_sha256":d.hexdigest(),
            "counts_by_source_policy_and_highway_class":{" / ".join(k):v for k,v in sorted(mapped.items())},
            "relation_path_projection":dict(n),
            "relation_path_binding_sha256":rd.hexdigest(),
            "wire_turn_restrictions_written":False,"new_s5_or_s7_written":False,"native_route_verified":False}


def install_private_binding(directory, data, turn_data, edge_sha, turn_sha):
    check(directory.name.endswith(".NON_DRIVABLE") and directory.parent.is_dir()
          and not directory.parent.is_symlink() and not directory.is_symlink() and not directory.exists(),
          "binding output must be a new .NON_DRIVABLE directory")
    check(hashlib.sha256(data).hexdigest()==edge_sha and hashlib.sha256(turn_data).hexdigest()==turn_sha,
          "private binding content lost its validated lineage")
    tmp=Path(tempfile.mkdtemp(prefix=".source-binding-",dir=directory.parent))
    try:
        for name,blob in {
              "EDGE-BINDING.private.ndjson":data,"TURN-WITNESSES.private.ndjson":turn_data,
              "BINDING-RECEIPT.json":dj({
                  "schema":"omega006-private-road-ir-to-mp0-binding-v1","release":"NO_GO",
                  "osm_source_sha256":EXACT_XML,"exact_mf005_mp0_sha256":MF5,
                  "edge_ndjson_sha256":edge_sha,"turn_ndjson_sha256":turn_sha,
                  "native_rules_known_or_encoded":False})+b"\n",
        }.items():
            with os.fdopen(os.open(tmp/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"wb") as f:
                check(f.write(blob)==len(blob),"short private binding write")
        check(not directory.exists() and not directory.is_symlink(),"output appeared during binding")
        tmp.rename(directory)
    except Exception:
        shutil.rmtree(tmp)
        raise


def audit(directory, source, repo=None, candidate=None, archive=None, private_binding=None):
    check(private_binding is None or all(x is not None for x in (repo,candidate,archive)),
          "private binding requires the pinned repository, exact candidate and archive")
    report=json.loads((directory/"ROAD-IR-RECEIPT.json").read_text())
    path=directory/"ROAD-IR.NON_DRIVABLE.sqlite"
    check(file_sha(path)==report["local_db_sha256"],"database file digest mismatch")
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        points,verified=layout(db,source,report)
        output={"schema":"omega006-road-ir-independent-readback-v1","source":report["source"],
                "db_logical_sha256":report["logical_sha256"],"independent_writer_imported":False,
                "native_acceptance_not_verified":True,"readback":verified,"release":"NO_GO"}
        if any(x is not None for x in (repo,candidate,archive)):
            check(all(x is not None for x in (repo,candidate,archive)) and
                  report["source"]["osm_sha256"]==EXACT_XML and report["source"]["window_e7"] is None,
                  "binding requires complete exact H26 source archive plus full MF005 MP0")
            output["mp0_binding"]=graph_binding(db,points,repo,candidate,archive,private_binding)
    return output


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory",type=Path);p.add_argument("source",type=Path)
    for flag in ("repo","candidate","archive"):
        p.add_argument("--"+flag,type=Path)
    p.add_argument("--private-binding",type=Path)
    print(json.dumps(audit(**vars(p.parse_args())),sort_keys=True,indent=2))
