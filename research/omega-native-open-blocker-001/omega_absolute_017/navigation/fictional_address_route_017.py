#!/usr/bin/env python3
"""Independent partial-route comparator over the named Road017 S5/S7/S8 bytes.

This is an exhaustive bounded toy search, not a Siemens or drivable route.
It cannot grant permission for any unconfirmed restriction, provider state,
doorway access, physical release, or real address.
"""
from __future__ import annotations

from argparse import ArgumentParser
from dataclasses import dataclass
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

BASE = "ee85fdb6b2f02438f717166de725df54c5fe9ee6"
ROAD = Path(__file__).resolve().parent.parent / "road"
NO_GO = "BLOCKER 001 / NO_GO"
SCHEMA = "omega017-lab-address-partial-route-v1"
FIXTURE = ROAD/"ROAD-FIXTURE-017.json"
FENCE = "FICTIONAL DECODED ROAD TRANSACTION; NON_DRIVABLE"
ROUTE = ("FEED","BLUE","B_LINK","GREEN","C_THROUGH")


def need(ok,why):
    if not ok:
        raise ValueError(why)


def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":"),allow_nan=False).encode()


def ds(raw):
    return sha256(raw).hexdigest()


def scoped(repo):
    rev=subprocess.check_output(("git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"),
                               text=True,timeout=30).strip()
    need(rev==BASE,"wrong exact published OMEGA 016")


def load_reader(path):
    raw=path.read_bytes()
    need(1000 <= len(raw) <= 60_000,"unsupported pinned exact Road017 reader")
    spec=importlib.util.spec_from_file_location("_omega017_route_wire",path)
    m=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=m
    exec(compile(raw,str(path),"exec"),vars(m))
    return m,ds(raw)


@dataclass(frozen=True,order=True)
class Arc:
    edge: str
    start: str
    end: str
    side: int
    length: int
    key: int
    peer: int | None
    typed_start: tuple
    typed_end: tuple

    @property
    def natural(self):
        return (0,self.length) if self.side==0 else (self.length,0)


@dataclass(frozen=True,order=True)
class Piece:
    arc: Arc
    first: int
    last: int

    def __post_init__(self):
        need(all(type(v) is int and 0<=v<=self.arc.length for v in (self.first,self.last)) and
             (self.first<self.last if self.arc.side==0 else self.first>self.last),
             "piece must be positive and directed on its S5 interval")

    @property
    def length(self):
        return abs(self.last-self.first)


@dataclass(frozen=True)
class Address:
    claim: str
    edge: str
    rd: int
    side: int
    number: int
    offset: int
    length: int
    owner_key: int
    xy: tuple
    revision: str
    edition: str

    @property
    def anchor(self):
        return (self.edge,self.offset)


@dataclass(frozen=True)
class Holds:
    turns: frozenset
    history: frozenset
    blocked_nodes: frozenset
    blocked_ways: frozenset


def source_holds(source, denied):
    nids={n[5]:n[0] for n in source["nodes"]}
    wids={e[5]:e[0] for e in source["edges"]}
    pairs=set(denied)
    history=set()
    nodes=set()
    ways=set()
    originals=[]
    for row in source["records"]:
        if row["kind"]!="hold":
            continue
        record=row["original"]
        kind, ident=record["type"],record["id"]
        originals.append((kind,ident,record["version"]))
        if kind=="node":
            nodes.add(nids[ident])
        elif kind=="way":
            ways.add(wids[ident])
        elif kind=="relation":
            members=record["members"]
            roles=[(a,c) for a,_,c in members]
            if roles==[("way","from"),("way","via"),("way","to")]:
                history.add(tuple(wids[i] for _,i,_ in members))
            elif roles==[("way","from"),("node","via"),("way","to")]:
                f,v,t=(m[1] for m in members)
                pairs.add((nids[v],wids[f],wids[t]))
            else:
                raise ValueError("unrepresentable held history; no route")
        else:
            raise ValueError("unrepresentable held restriction; no route")
    need(len(originals)==4 and len(set(originals))==4 and len(history)==len(ways)==len(nodes)==1,
         "loss or ambiguity in explicit held source records")
    return Holds(frozenset(pairs),frozenset(history),frozenset(nodes),frozenset(ways)), sorted(originals)


def qualified(arcs):
    need(0<len(arcs)<=64 and len({(arc.edge,arc.side) for arc in arcs})==len(arcs),
         "missing or ambiguous toy graph")
    need(all(isinstance(a,Arc) and type(a.length) is int and 0<a.length<65536 and
             type(a.side) is int and a.side in (0,1) and a.start!=a.end and
             a.typed_start!=a.typed_end and len(a.typed_start)==len(a.typed_end)==3 and
             type(a.key) is int and type(a.peer) in (int,type(None)) and
             (a.peer is None or a.peer!=a.key) for a in arcs),"wrong bounded graph input")
    for a in arcs:
        for b in arcs:
            if a.end==b.start:
                need(a.typed_end==b.typed_start,"same name but different typed transition")


def permitted(prior,piece,policy):
    arc=piece.arc
    if arc.edge in policy.blocked_ways or arc.start in policy.blocked_nodes or arc.end in policy.blocked_nodes:
        return False
    if prior:
        last=prior[-1].arc
        if last.end!=arc.start or last.typed_end!=arc.typed_start or last.edge==arc.edge:
            return False
        if (arc.start,last.edge,arc.edge) in policy.turns:
            return False
    keys=tuple(p.arc.edge for p in prior)+(arc.edge,)
    return not any(keys[-len(h):]==h for h in policy.history)


def enumerate_route(arcs,start,end,policy,*,revision,edition):
    """Minimum positive partial path over finite vertex-simple toy routes only.

    Positions are interior to separately proven local S8 witness edges.
    Refuse source/target ambiguity; never reconstruct a direction from XY.
    """
    qualified(arcs)
    need(0<=len(policy.history)<=4 and all(2<=len(h)<=4 for h in policy.history),
         "invalid held history budget")
    outgoing={}
    for a in sorted(arcs):
        outgoing.setdefault(a.start,[]).append(a)
    for q in (start,end):
        need(q.revision==revision and q.edition==edition,"exact endpoint revision and disabled edition required")
        options=[a for a in arcs if a.edge==q.edge]
        need(options and all(a.key==q.owner_key and a.peer is None and a.length==q.length for a in options) and
             0<q.offset<q.length,"address must bind to the current local S8 owner and interior position")
    if start.anchor==end.anchor:
        same=[a for a in arcs if a.edge==start.edge]
        need(start.owner_key==end.owner_key and start.xy==end.xy,"ambiguous same-edge position")
        need(any(permitted((),Piece(a,*a.natural),policy) for a in same),"unresolved same-point owner")
        return (0,())
    results=[]
    explored=0

    def record(rows):
        results.append((sum(r.length for r in rows),tuple(rows)))

    def walk(v,seen,sofar):
        nonlocal explored
        explored+=1
        need(explored<=8192,"toy search exhausted, file remains held")
        for a in outgoing.get(v,()):
            if a.edge==start.edge:
                continue
            first,last=a.natural
            if a.edge==end.edge:
                finishing=Piece(a,first,end.offset)
                if permitted(sofar,finishing,policy):
                    record((*sofar,finishing))
                continue
            if a.end in seen:
                continue
            whole=Piece(a,first,last)
            if permitted(sofar,whole,policy):
                walk(a.end,seen|{a.end},(*sofar,whole))

    for a in sorted(arcs):
        if a.edge!=start.edge:
            continue
        if a.edge==end.edge and (start.offset<end.offset if a.side==0 else start.offset>end.offset):
            direct=Piece(a,start.offset,end.offset)
            if permitted((),direct,policy):
                record((direct,))
        if start.edge==end.edge:
            continue  # same-edge control is explicitly direct only
        lead=Piece(a,start.offset,a.natural[1])
        if permitted((),lead,policy):
            walk(a.end,{a.end},(lead,))
    return min(results,key=lambda x: (x[0],tuple(
        (p.arc.edge,p.arc.side,p.first,p.last) for p in x[1]))) if results else None


def address_from(source,owners,rows,claim,revision,edition):
    selection=[row for row in rows if row["claim"]==claim]
    definition=[row for row in source["address_claims"] if row["claim"]==claim]
    need(len(selection)==len(definition)==1,"unique current S8 and survey row required")
    a,b=selection[0],definition[0]
    need(all(a[k]==b[k] for k in ("claim","edge","side","number","xy","doorway_xy")),
         "readback differs from explicit source address")
    o=owners[a["edge"],a["part"]]
    need(o["s5_key"]==a["s5_key"] and a["rd"]==source["street_by_edge"][a["edge"]] and
         a["position_class"]==4 and 2*a["offset"]==o["metric"] and a["offset"]>0 and
         o["ordinal"]==a["ordinal"] and o["parcel"]==a["parcel"] and
         not any(e["foreign"] for e in o["ends"]),
         "address does not select exact local midpoint ownership, source side or S7")
    return Address(claim,a["edge"],a["rd"],a["side"],a["number"],a["offset"],o["metric"],
                   a["s5_key"],tuple(a["xy"]),revision,edition)


def make_arcs(source,owners,observed_peers):
    node_parts={n[0]:n[1] for n in source["nodes"]}
    results=[]
    for (edge,part),owner in sorted(owners.items()):
        ends=owner["ends"]
        for side in (0,1):
            depart,arrive=ends[side],ends[1-side]
            if depart["foreign"] or not owner["flags"] & (0x100<<(1-side)):
                continue
            need(node_parts[depart["node"]]==part,"departure from unowned physical copy")
            peer=None
            if arrive["foreign"]:
                remote=owners[edge,node_parts[arrive["node"]]]
                expected=remote["ends"][1-side]
                need(not expected["foreign"] and expected["typed_xyz"]==arrive["typed_xyz"] and
                     expected["node"]==arrive["node"] and remote["metric"]==owner["metric"] and
                     remote["flags"]==owner["flags"] and
                     [r["typed_xyz"] for r in ends]==[r["typed_xyz"] for r in remote["ends"]],
                     "destination receiving copy differs in exact typed endpoints or sharing attributes")
                peer=remote["s5_key"]
                need(observed_peers.get(owner["s5_key"])==peer and
                     observed_peers.get(peer)==owner["s5_key"],"reciprocal exact physical registry disagrees")
            results.append(Arc(edge,depart["node"],arrive["node"],side,owner["metric"],owner["s5_key"],peer,
                               tuple(depart["typed_xyz"]),tuple(arrive["typed_xyz"])))
    qualified(results)
    return tuple(results)


def report_layout(source,layout):
    owners={(a["edge"],a["part"]):a for a in layout["owners"]}
    need(len(owners)==len(layout["owners"]),"duplicate physical edge owner")
    policy,held=source_holds(source,layout["denied"])
    arcs=make_arcs(source,owners,layout["peers"])
    names=("WEST_EVEN","WEST_ODD","ORCHARD_EVEN","THROUGH_EVEN")
    pins={"revision":layout["revision_sha256"],"edition":layout["edition_sha256"]}
    start,odd,blocked,end=(address_from(source,owners,layout["addresses"],s,**pins) for s in names)
    need(start.rd==end.rd and start.owner_key!=end.owner_key and start.edge!=end.edge,
         "comparison must distinguish same named street with different physical S8 owners")
    need(start.anchor==odd.anchor and start.number!=odd.number and start.side!=odd.side and
         start.owner_key==odd.owner_key,"duplicate-position opposite-frontage test is not independent")
    res=enumerate_route(arcs,start,end,policy,**pins)
    need(res is not None and tuple(p.arc.edge for p in res[1])==ROUTE and
         enumerate_route(arcs,odd,end,policy,**pins)==res and enumerate_route(arcs,start,odd,policy,**pins)==(0,()),
         "expected distinct decoded addresses and exact typed two-seam corridor")
    need(enumerate_route(arcs,end,start,policy,**pins) is None and
         enumerate_route(arcs,blocked,end,policy,**pins) is None,
         "wrong direction or unresolved via-way admitted")
    wrong=Holds(policy.turns, frozenset(), policy.blocked_nodes, policy.blocked_ways)
    # Controlled model differential only; never published as route output.
    remove_hold=enumerate_route(arcs,blocked,end,wrong,**pins)
    need(remove_hold and tuple(p.arc.edge for p in remove_hold[1])==
         ("B_SPUR","B_LINK","GREEN","C_THROUGH"),"test does not discriminate via-way provenance")
    total,pieces=res
    whole=sum(p.arc.length for p in pieces)
    need(total==whole-start.offset-(end.length-end.offset) and whole>total,
         "clipping failed or two copies of a physical seam counted")
    need([p.arc.edge for p in pieces if p.arc.peer is not None]==["BLUE","GREEN"],"expected exact two seams")
    need(all(x.arc.end==y.arc.start and x.arc.typed_end==y.arc.typed_start
             for x,y in zip(pieces[:-1],pieces[1:],strict=True)),"path does not join exact typed endpoints")
    output={"immutable_revision_sha256":layout["revision_sha256"],
            "road_physical_graph_sha256":layout["graph_sha256"],
            "common_disabled_edition_sha256":layout["edition_sha256"],
            "source_and_target_street_rd":start.rd,
            "source_and_target_distinct_physical_s8_owners":True,
            "opposite_frontage_distinct_s8_identity_same_route":True,
            "opposite_frontage_same_position_zero_metric":True,
            "source_address":[start.claim,start.number,start.side,start.owner_key,start.offset],
            "target_address":[end.claim,end.number,end.side,end.owner_key,end.offset],
            "logical_path":[p.arc.edge for p in pieces],"one_count_per_logical_seam":True,
            "edge_pieces":[{"logical_edge":p.arc.edge,"direction_side":p.arc.side,
                            "physical_owner_key":p.arc.key,"receiving_replica_key":p.arc.peer,
                            "typed_departure":list(p.arc.typed_start),"typed_arrival":list(p.arc.typed_end),
                            "first_offset":p.first,"last_offset":p.last,"stored_full_edge_units":p.arc.length,
                            "clipped_piece_units":p.length} for p in pieces],
            "total_clipped_stored_metric_units":total,
            "sum_unclipped_stored_metric_units":whole,
            "negative_reverse_and_held_via_way_no_vertex_simple_solution":True,
            "removing_held_via_way_would_false_allow_control":True,
            "comparison_not_vehicle_permission":True}
    output["independent_result_sha256"]=ds(canonical(output))
    return output,held,(arcs,start,end,policy,pins)


def reader_contract(reader,path,source,letter):
    # Explicit public readback ABI. Exact physical ownership is reconstructed
    # from pages, compared with the sidecar, never guessed from metadata alone.
    verified=reader.open_layout(path)
    need(verified["source_declarations"]==source and verified["layout"]==letter,
         "different disclosed fictional geometry/claims or swapped physical layout")
    return verified


def run(repo,transaction,fixture=FIXTURE):
    scoped(repo)
    need(transaction.name.endswith(".NON_DRIVABLE") and transaction.is_dir() and not transaction.is_symlink(),
         "expected private NON_DRIVABLE transaction directory")
    raw=fixture.read_bytes()
    need(len(raw)<40_000,"unsupported fixture extent")
    source=json.loads(raw)
    need(source["scope"]==FENCE,"wrong named fictional control fixture")
    reader,pin=load_reader(ROAD/"road_readback_017.py")
    results={}
    cases={}
    held=[]
    for letter in "AB":
        layout=reader_contract(reader,transaction/letter,source,letter)
        row,h,case=report_layout(source,layout)
        cases[letter]=case
        need(not held or held==h,"held restrictions drifted between layouts")
        held=h
        results[letter]=row
    a,b=results["A"],results["B"]
    need(a["logical_path"]==b["logical_path"] and
         a["total_clipped_stored_metric_units"]==b["total_clipped_stored_metric_units"] and
         a["immutable_revision_sha256"]!=b["immutable_revision_sha256"] and
         [x["physical_owner_key"] for x in a["edge_pieces"]]!=[x["physical_owner_key"] for x in b["edge_pieces"]],
         "logical metric or actual physical key differential differs")
    a_arcs,a_start,a_end,a_policy,a_pins=cases["A"]
    b_end=cases["B"][2]
    need((a_end.owner_key,a_end.edge,a_end.offset,a_end.number,a_end.side,a_end.xy)==
         (b_end.owner_key,b_end.edge,b_end.offset,b_end.number,b_end.side,b_end.xy),
         "fixture must demonstrate a coincident S5 number across editions")
    try:
        enumerate_route(a_arcs,a_start,b_end,a_policy,**a_pins)
    except ValueError as e:
        need("exact endpoint revision" in str(e),"wrong mixed-address rejection reason")
    else:
        raise ValueError("coincident endpoint key admitted despite foreign edition")
    for k,d in (("expected_revision",a["immutable_revision_sha256"]),
                ("expected_edition",a["common_disabled_edition_sha256"])):
        try:
            reader.open_layout(transaction/"B",**{k:d})
        except ValueError:
            pass
        else:
            raise ValueError("same controls must reject another real physical layout with an A pin")
    return {"schema":SCHEMA,"base_commit":BASE,"release":NO_GO,"gates_promoted":[],
            "route_calculation_live":False,"native_SetDestination_or_RouteCalculation":False,
            "route_finalization_complete":False,"media_created":False,"physical_acceptance":False,
            "fixture_sha256":ds(raw),"wire_reader_sha256":pin,"held_source_identities":held,"layouts":results,
            "author_s8_is_fictional":True,"logical_path_and_clipping_invariant_across_distinct_physical_layouts":True,
            "wrong_physical_revision_and_disabled_edition_rejected":True,
            "coincident_target_key_with_foreign_edition_rejected":True,
            "native_provider":False,"scope":"independent vertex-simple diagnostic under conservative toy rules; "
                              "stored S5 length units, not native cost/time/permission or drivable output"}


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True)
    p.add_argument("--transaction",type=Path,required=True)
    p.add_argument("--fixture",type=Path,default=FIXTURE)
    a=p.parse_args()
    try:
        res=run(a.repo,a.transaction,a.fixture)
    except (ValueError,OSError,KeyError,IndexError,subprocess.SubprocessError) as e:
        p.exit(2,"OMEGA 017 FICTIONAL ROUTE HOLD: "+str(e)+"\n")
    print(json.dumps(res,sort_keys=True,indent=2))


if __name__=="__main__":
    main()
