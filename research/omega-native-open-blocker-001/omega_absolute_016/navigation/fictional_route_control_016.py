#!/usr/bin/env python3
"""Independent finite routing comparison of two private, fictional layouts.

Read-only over the compiled laboratory pages. Native local turns are ordinary
format observations. The search here is Python, not Siemens, and unresolved
source rules are held conservatively, not turned into approvals.
"""
from __future__ import annotations

from argparse import ArgumentParser
from dataclasses import dataclass
from dataclasses import replace
from heapq import heappop, heappush
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import sys

from native_goal_order_016 import NO_GO, canonical, digest, need

FIXTURE_SHA="42d1fc049e4ad34128b382ed6d0a6a629bf3ca0068f6c69e09037a4eed329fec"
ROAD=Path(__file__).resolve().parent.parent/"road"
ROUTE=("FEED","BLUE","B_LINK","GREEN","C_THROUGH")
FENCED="FICTIONAL DECODED ROAD TRANSACTION; NON_DRIVABLE"


@dataclass(frozen=True, order=True)
class Arc:
    name: str
    departure: str
    arrival: str
    weight: int
    source_key: int
    reciprocal_key: int | None = None


@dataclass(frozen=True)
class Rules:
    pair: frozenset = frozenset()
    history: frozenset = frozenset()
    node: frozenset = frozenset()
    way: frozenset = frozenset()


def allowed(trail,arc,rules):
    if arc.departure in rules.node or arc.arrival in rules.node or arc.name in rules.way:
        return False
    if trail and (arc.name==trail[-1] or (arc.departure,trail[-1],arc.name) in rules.pair):
        return False
    extended=trail+(arc.name,)
    return not any(extended[-len(s):]==s for s in rules.history)


def checked_arcs(arcs):
    need(0 < len(arcs) <= 256 and
         len({(a.name,a.departure) for a in arcs})==len(arcs) and
         all(isinstance(a,Arc) and a.name and a.departure and a.arrival!=a.departure and
             type(a.weight) is int and a.weight > 0 for a in arcs),
         "bounded unique nonzero directed comparison arcs required")


def shortest(arcs,start,end,rules,*,vertex_simple=True):
    """Bounded laboratory minimum; supports controlled repeat counterexample."""
    need(type(vertex_simple) is bool, "invalid finite path comparison profile")
    checked_arcs(arcs)
    outgoing={}
    for a in sorted(arcs):
        outgoing.setdefault(a.departure,[]).append(a)
    keep=max((len(s)-1 for s in rules.history),default=1)
    need(1<=keep<=4, "unsupported finite history")
    if start in rules.node or end in rules.node:
        return None
    points={v:1<<i for i,v in enumerate(sorted({start,end}|{v for a in arcs for v in (a.departure,a.arrival)}))}
    visited0=points[start] if vertex_simple else 0
    queue=[(0,(),start,(),visited0)]
    best={(start,(),visited0):(0,())}
    index={(a.name,a.departure):a for a in arcs}
    while queue:
        score,steps,at,trail,visited=heappop(queue)
        if (score,steps)!=best[(at,trail,visited)]:
            continue
        if at==end:
            return score,tuple(index[k] for k in steps)
        for a in outgoing.get(at,()):
            if not allowed(trail,a,rules) or (vertex_simple and visited&points[a.arrival]):
                continue
            arrived=visited|points[a.arrival] if vertex_simple else 0
            following=(trail+(a.name,))[-keep:]
            key=(a.arrival,following,arrived)
            next_score=(score+a.weight,steps+((a.name,a.departure),))
            if key not in best or next_score<best[key]:
                best[key]=next_score
                heappush(queue,(*next_score,*key))
        need(len(best)<=8192,"bounded fictional route state exhausted")
    return None


def independent_holds(source):
    ways={e[5]:e[0] for e in source["edges"]}
    nodes={n[5]:n[0] for n in source["nodes"]}
    pair=set()
    history=set()
    node=set()
    way=set()
    retained=[]
    for hold in source["records"]:
        if hold["kind"]!="hold":
            continue
        raw=hold["original"]
        retained.append([raw["type"],raw["id"],raw["version"]])
        if raw["type"]=="node":
            node.add(nodes[raw["id"]])
        elif raw["type"]=="way":
            way.add(ways[raw["id"]])
        else:
            members=raw["members"]
            if [(kind,role) for kind,_,role in members]==[("way","from"),("way","via"),("way","to")]:
                history.add(tuple(ways[i] for _,i,_ in members))
            else:
                need([(kind,role) for kind,_,role in members]==
                     [("way","from"),("node","via"),("way","to")],"unknown held relation; do not grant")
                pair.add((nodes[members[1][1]],ways[members[0][1]],ways[members[2][1]]))
    need(len(retained)==4 and len(history)==len(pair)==len(node)==len(way)==1,
         "not every unresolved fictional record is represented")
    return Rules(frozenset(pair),frozenset(history),frozenset(node),frozenset(way)),sorted(retained)


def read_json(path,size):
    def unique(items):
        out={}
        for k,v in items:
            need(k not in out,"duplicate route comparison key")
            out[k]=v
        return out
    with path.open("rb") as inp:
        raw=inp.read(size+1)
    need(len(raw)<=size,"comparison input exceeds finite extent")
    return json.loads(raw,object_pairs_hook=unique),raw


def load_reader(path):
    raw=path.read_bytes()
    need(len(raw)<25000,"reader not in expected extent")
    spec=spec_from_file_location("_omega016_route_wire_reader",path)
    m=module_from_spec(spec)
    sys.modules[spec.name]=m
    exec(compile(raw,str(path),"exec"),vars(m))
    return m,digest(raw)


def represented(reader,source,pages,binding,layout,holds):
    reader.exact_binding(pages,binding)
    need(binding["schema"]=="omega016-private-typed-bind-v1" and binding["layout"]==layout and
         binding["variant"]=="MIXED" and binding["release"]==NO_GO and
         binding["native_provider"] is False,"not a held physical route profile")
    _,owners,denied,veto,names,_,alias,peers=reader.image(pages,source,layout)
    arcs=[]
    for (name,parcel),owner in sorted(owners.items()):
        for side in (0,1):
            a,b=owner["ends"][side],owner["ends"][1-side]
            if a["foreign"] or (name,side,parcel) in veto:
                continue
            reciprocal=None
            if b["foreign"]:
                destination,other=peers[parcel,owner["ordinal"]]
                counterpart=owners[names[destination][other],destination]
                need(counterpart["ends"][1-side]["node"]==b["node"] and
                     counterpart["ends"][1-side]["typed_xyz"]==b["typed_xyz"] and
                     counterpart["ends"][1-side]["foreign"] is False and
                     counterpart["metric"]==owner["metric"],"nonidentical signed seam, reject")
                reciprocal=counterpart["s5_key"]
            arcs.append(Arc(name,a["node"],b["node"],owner["metric"],owner["s5_key"],reciprocal))
    mixed=replace(holds,pair=holds.pair|denied)
    by_xy={(n,p):ct for n,p,_,ct in alias}
    need(by_xy["BLUE","A"]==by_xy["RED","A"]==2 and
         owners["BLUE","A"]["ends"][1]["typed_xyz"][:2]==owners["RED","A"]["ends"][1]["typed_xyz"][:2] and
         owners["BLUE","A"]["ends"][1]["typed_xyz"][2]!=owners["RED","A"]["ends"][1]["typed_xyz"][2],
         "the two true typed reciprocal seams must be ambiguous under XY indexing")
    checked_arcs(arcs)
    return tuple(arcs),mixed


def apply_tests(arcs,rules):
    fwd=shortest(arcs,"WEST","CEND",rules)
    need(fwd is not None and tuple(a.name for a in fwd[1])==ROUTE,
         "ordinary comparison does not preserve the intended two-seam path")
    crossings=[(a.name,a.source_key,a.reciprocal_key) for a in fwd[1] if a.reciprocal_key is not None]
    need([a[0] for a in crossings]==["BLUE","GREEN"] and
         not any(a==b for _,a,b in crossings) and fwd[0]==sum(a.weight for a in fwd[1]),
         "duplicated seam or cost counted twice")
    negatives=[("CEND","WEST"),("WEST","CBAD"),("B_DROP","CEND"),("WEST","UPPER_SPUR")]
    need(all(shortest(arcs,a,b,rules) is None for a,b in negatives),"held or disconnected scenario became available")
    pair_only=shortest(arcs,"B_DROP","CEND",replace(rules,history=frozenset()))
    need(pair_only is not None and tuple(a.name for a in pair_only[1])==
         ("B_SPUR","B_LINK","GREEN","C_THROUGH"),"test cannot distinguish pair-only approximation")
    loop_allowed=shortest(arcs,"B_DROP","CEND",rules,vertex_simple=False)
    need(loop_allowed is not None and len({a.departure for a in loop_allowed[1]})<len(loop_allowed[1]),
         "adversarial permissive repeat comparison does not demonstrate the bounded distinction")
    return {"logical_path":[a.name for a in fwd[1]],"independent_sum_metric_units":fwd[0],
            "actual_departure_keys":[a.source_key for a in fwd[1]],
            "typed_reciprocal_seams":crossings,"negative_vertex_simple_pairs":negatives,
            "permissive_same_history_search_used_repeated_vertices":True,
            "dropping_history_hold_causes_false_availability_with_no_repeats":True,"comparison_not_vehicle_permission":True}


def run(transaction,fixture,reader_path):
    need(transaction.name.endswith(".NON_DRIVABLE"),"private NON_DRIVABLE directory required")
    source,body=read_json(fixture,100000)
    need(digest(body)==FIXTURE_SHA and source["scope"]==FENCED,"wrong fictional fixture")
    reader,reader_hash=load_reader(reader_path)
    holds,retained=independent_holds(source)
    reports,layout_data={},{}
    for layout in ("A","B"):
        tr=transaction/layout
        bind,_=read_json(tr/"binding.json",100000)
        pages={}
        for parcel in sorted(source["parcels"]):
            with (tr/f"{parcel}.NON_DRIVABLE.page").open("rb") as inp:
                pages[parcel]=inp.read(16385)
        arcs,mixed=represented(reader,source,pages,bind,layout,holds)
        reports[layout]={"revision_sha256":bind["revision_sha256"],**apply_tests(arcs,mixed)}
        layout_data[layout]=(pages,bind)
    a,b=reports["A"],reports["B"]
    need(a["logical_path"]==b["logical_path"] and a["independent_sum_metric_units"]==b["independent_sum_metric_units"] and
         a["actual_departure_keys"]!=b["actual_departure_keys"] and a["revision_sha256"]!=b["revision_sha256"],
         "layout invariance/control variation not met")
    try:
        reader.exact_binding(layout_data["A"][0],layout_data["B"][1])
    except ValueError:
        wrong=True
    else:
        wrong=False
    need(wrong,"mixed revisions admitted")
    return {"schema":"omega016-fictional-two-seam-route-comparator-v1","release":NO_GO,"gates_promoted":[],
            "fixture_sha256":digest(body),"wire_readback_code_sha256":reader_hash,
            "layouts":reports,"held_source_identities":retained,"mixed_layout_binding_rejected":True,
            "logical_path_invariant_with_changed_physical_keys":True,"native_provider":False,
            "native_SetDestination_or_RouteCalculation":False,"route_finalization_complete":False}


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("--transaction",type=Path,required=True)
    p.add_argument("--fixture",type=Path,default=ROAD/"ROAD-FIXTURE-016.json")
    p.add_argument("--road-reader",type=Path,default=ROAD/"road_readback_016.py")
    a=p.parse_args()
    try:
        report=run(a.transaction,a.fixture,a.road_reader)
    except (ValueError,OSError,KeyError,TypeError) as e:
        p.exit(2,f"OMEGA 016 FICTIONAL ROUTE HOLD: {e}\n")
    print(json.dumps(report,sort_keys=True,indent=2))


if __name__=="__main__":
    main()
