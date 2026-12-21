"""Audit the 12 previously held road relations and all regional missing-reference occurrences."""
import argparse
import collections
import hashlib
import importlib.util
import json
from pathlib import Path
import sqlite3
import tempfile

OLDER = Path("research/omega-native-open-blocker-001/omega_absolute_026/completion/geometry/source_closure_026.py")
N_MAX = 450000
M_MAX = 32000
R_LIMIT = 4

def load(base):
    spec = importlib.util.spec_from_file_location("o26_source_closure", base / OLDER)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

def typecount(entries):
    return dict(sorted(collections.Counter(k[:1].decode() for k in entries).items()))

def ordered(source, path):
    with path.open("rb") as f:
        for row in f:
            key, fields = source.fields(row)
            yield key, fields, row

def get_held(source, region, osm, work):
    path = work / "roots.opl"
    if source.run([osm,"cat","-t","relation","-f","opl",str(region)], path):
        raise ValueError("regional relation read failed")
    result = {}
    for k, f, orig in ordered(source, path):
        if not {b"type=route",b"route=road"} <= set(f[b"T"].split(b",")):
            continue
        refs = source.refs(k,f)
        why = [tag for tag, active in (("EMPTY",not refs),("OVERSIZE",len(refs)>128),
               ("NESTED",any(x[:1]==b"r" for x in refs))) if active]
        if why:
            if k in result:
                raise ValueError("duplicate root")
            result[k] = (refs,why,orig)
    if len(result) != 12:
        raise ValueError("not the exact prior held population")
    return result

def walk(root, adjacency):
    seen=set()
    active=set()
    visiting=[(root,0,False)]
    cycle=False
    unresolved=set()
    while visiting:
        k,depth,closing=visiting.pop()
        if closing:
            active.remove(k)
            continue
        if k in active:
            cycle=True
            continue
        if k in seen:
            continue
        seen.add(k)
        if k[:1]!=b"r":
            continue
        if k not in adjacency or depth > R_LIMIT:
            unresolved.add(k)
            continue
        active.add(k)
        visiting.append((k,depth,True))
        visiting.extend((x,depth+1,False) for x in reversed(adjacency[k]))
    return seen,unresolved,cycle

def held(source,national,region,osm,work):
    roots=get_held(source,region,osm,work)
    adjacency={}
    rows={}
    pending=set(roots)
    for depth in range(R_LIMIT+1):
        if not pending:
            break
        if len(pending)+len(rows)>M_MAX:
            raise ValueError("nested relation budget exceeded")
        got=source.lookup(national,pending,osm,work,f"r-{depth}")
        rows.update(got)
        for r in got:
            adjacency[r]=source.refs(*source.fields(got[r]))
        pending={x for r in got for x in adjacency[r] if x[:1]==b"r" and x not in rows}
    for r,(_,_,original) in roots.items():
        if rows.get(r)!=original:
            raise ValueError("held root did not reproduce nationally")
    walks={r: walk(r,adjacency) for r in roots}
    children=set().union(*(s for s,_,_ in walks.values()))
    direct={k for k in children if k[:1]!=b"r"}
    if len(direct)>M_MAX:
        raise ValueError("member budget exceeded")
    objs=source.lookup(national,direct,osm,work,"members")
    way_nodes={k:source.refs(*source.fields(o)) for k,o in objs.items() if k[:1]==b"w"}
    nodes={v for ref in way_nodes.values() for v in ref}
    if len(nodes)>N_MAX:
        raise ValueError("node budget exceeded")
    found=source.lookup(national,nodes,osm,work,"nodes")
    inventory=set(rows)|set(objs)|set(found)
    wanted=children|nodes
    local=source.lookup(region,wanted,osm,work,"in-window")
    rows_all={**rows,**objs,**found}
    if any(rows_all.get(k)!=v for k,v in local.items()):
        raise ValueError("local-national object bytes differ")
    report=[]
    for r,(root_refs,reason,_) in sorted(roots.items()):
        seen,unresolved,cycle=walks[r]
        need=seen|{n for k in seen for n in way_nodes.get(k,[])}
        unavailable=need-inventory
        report.append(dict(relation=int(r[1:]),prior_reasons=reason,direct_occurrences=len(root_refs),
            pending_relation_count=len(unresolved),cycle=cycle,national_missing_unique=typecount(unavailable),
            present_national_outside_window_unique=typecount((need&inventory)-local.keys()),
            source_geometry_closed=bool(root_refs) and not unavailable and not unresolved and not cycle,
            route_permission=False))
    return dict(population=len(report),closed=sum(x["source_geometry_closed"] for x in report),
                empty=sum("EMPTY" in x["prior_reasons"] for x in report),
                entries=report,nationally_present_outside_scope_unique=typecount(inventory-local.keys()),
                cause_counts=dict(collections.Counter(r for x in report for r in x["prior_reasons"])),
                max_relation_depth=R_LIMIT,max_typed_members=M_MAX,max_way_nodes=N_MAX,record_scope="read-only classification, no OSM object or geometry copied to public output")

def missing(source,national,index,osm,work):
    codes={"node":"n","way":"w","relation":"r"}
    if source.sha(index)!="cf2ae78abfcc3c435c057c6e05744753743c838d76063923985d22ce01a20107":
        raise ValueError("wrong exact window index")
    with sqlite3.connect(index.resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        count={(codes[k]+str(i)).encode():n for k,i,n in db.execute(
            "SELECT target_kind,target_id,count(*) FROM missing_references GROUP BY 1,2")}
    total=sum(count.values())
    if total != 51465 or len(count) != 28649:
        raise ValueError("not the exact prior logical gap population")
    found=source.lookup(national,count.keys(),osm,work,"full-gap-membership")
    by_kind={}
    for p in (b"n",b"w",b"r"):
        want={k for k in count if k[:1]==p}
        present=want&found.keys()
        by_kind[p.decode()]=dict(present_unique=len(present),present_occurrences=sum(count[k] for k in present),
                unavailable_unique=len(want-present),unavailable_occurrences=sum(count[k] for k in want-present))
    seq=sorted((k.decode(),"PRESENT_NATIONALLY" if k in found else "MISSING_NATIONALLY") for k in count)
    digest=hashlib.sha256(json.dumps(seq,ensure_ascii=False,separators=(",",":"),sort_keys=True).encode()).hexdigest()
    if digest!="e781b417ddcaeb03f9a1fda5ae8cd2799a17ce09aa28917c4fad50303f5f0c55":
        raise ValueError("typed gap membership did not match pinned historical digest")
    existing=sum(z["present_occurrences"] for z in by_kind.values())
    if existing!=49040:
        raise ValueError("occurrence counts no longer match")
    return dict(total_occurrences=total,unique_targets=len(count),membership_sha256=digest,
                national_present_occurrences=sum(z["present_occurrences"] for z in by_kind.values()),
                national_missing_occurrences=sum(z["unavailable_occurrences"] for z in by_kind.values()),by_type=by_kind,
                counters_separate_from_held_cohort=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("base","national","region","index"):
        p.add_argument(n,type=Path)
    p.add_argument("--osm",default="osmium")
    a=p.parse_args()
    source=load(a.base)
    if source.sha(a.national)!=source.NATIONAL or source.sha(a.region)!=source.WINDOW:
        p.error("wrong national or regional input SHA")
    with tempfile.TemporaryDirectory(dir=a.index.parent) as t:
        first=Path(t)/"gap"; first.mkdir()
        second=Path(t)/"held"; second.mkdir()
        result=dict(schema="omega027-source-residual/1",pin_national=source.NATIONAL,pin_region=source.WINDOW,
                    full_missing=missing(source,a.national,a.index,a.osm,first),
                    held_road_relations=held(source,a.national,a.region,a.osm,second),native_permissions=0,release=False)
    print(json.dumps(result,ensure_ascii=False,sort_keys=True,indent=2))

if __name__=="__main__":
    main()
