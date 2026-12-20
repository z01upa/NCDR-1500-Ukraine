#!/usr/bin/env python3
"""Exact-container fictional metric comparison, never OEM routing.

The public compiler consumes independently decoded disabled MP0 profiles only.
The optimizer and an independently structured exhaustive oracle agree on a small
state-bounded problem; no routes from production/real map inputs are accepted.
"""
from __future__ import annotations

from argparse import ArgumentParser
from collections import defaultdict
from dataclasses import dataclass, replace
from hashlib import sha256
import heapq
from itertools import count
import json
from pathlib import Path
import re
import sys

NO_GO = "BLOCKER 001 / NO_GO"
SCHEMA = "omega018-exact-disabled-container-route-differential-v1"
SOURCE_SCOPE = "FICTIONAL DECODED ROAD TRANSACTION; NON_DRIVABLE"
MAX_STATES = 65_536
MAX_ANCHORS = 16
Key = tuple[str, int, int, int]
XYZ = tuple[int, int, int]
Pair = tuple[str, str, str]


def need(ok, message):
    if not ok:
        raise ValueError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def digest(value):
    return sha256(canonical(value)).hexdigest()


def hash_id(text):
    return isinstance(text, str) and re.fullmatch("[0-9a-f]{64}", text) is not None


def key_no(value):
    return type(value) is int and 0 <= value < 2**31


@dataclass(frozen=True)
class Vertex:
    name: str
    xyz: XYZ
    s4: int


@dataclass(frozen=True)
class Arc:
    edge: str
    side: int
    depart: Vertex
    arrive: Vertex
    length: int
    s5: int
    reciprocal_s5: int | None
    rd: int

    @property
    def bounds(self):
        return (0, self.length) if self.side == 0 else (self.length, 0)


@dataclass(frozen=True)
class Piece:
    arc: Arc
    first: int
    last: int

    def __post_init__(self):
        need(type(self.first) is type(self.last) is int and
             0 <= self.first <= self.arc.length and 0 <= self.last <= self.arc.length and
             (self.first < self.last if self.arc.side == 0 else self.first > self.last),
             "bad directed clipped interval")

    @property
    def units(self):
        return abs(self.last - self.first)

    @property
    def logical_key(self) -> Key:
        return (self.arc.edge, self.arc.side, self.first, self.last)

    def report(self):
        a = self.arc
        return dict(logical_edge=a.edge, direction_side=a.side, physical_s5=a.s5,
                    reciprocal_physical_s5=a.reciprocal_s5, rd=a.rd,
                    physical_departure_s4=a.depart.s4, physical_arrival_s4=a.arrive.s4,
                    typed_departure=list(a.depart.xyz), typed_arrival=list(a.arrive.xyz),
                    first_offset=self.first, last_offset=self.last,
                    stored_full_edge_units=a.length, clipped_piece_units=self.units)


@dataclass(frozen=True)
class Anchor:
    claim: str
    edge: str
    side: int  # signed S8 address/roadside, not a route direction
    number: int
    rd: int
    s5: int
    position: int
    length: int
    xy: tuple[int, int]
    revision: str
    edition: str

    @property
    def identity(self):
        return (self.edge, self.s5, self.position, self.xy)

    def report(self):
        return dict(claim=self.claim, edge=self.edge, number=self.number,
                    s8_roadside=self.side, owner_s5=self.s5, rd=self.rd,
                    stored_position=self.position)


@dataclass(frozen=True)
class Policy:
    turns: frozenset[Pair] = frozenset()
    held_turns: frozenset[Pair] = frozenset()
    held_history: frozenset[tuple[str, ...]] = frozenset()
    held_nodes: frozenset[str] = frozenset()
    held_edges: frozenset[str] = frozenset()
    held_all: tuple[tuple[str, int, int], ...] = ()
    source_holds: tuple[tuple[str, int, int], ...] = ()


@dataclass(frozen=True)
class Model:
    arcs: tuple[Arc, ...]
    anchors: tuple[Anchor, ...]
    policy: Policy
    revision: str
    edition: str
    container: str

    def __post_init__(self):
        need(all(hash_id(k) for k in (self.revision, self.edition, self.container)),
             "exact profile digests required")
        need(0 < len(self.arcs) <= 128 and len(self.anchors) <= MAX_ANCHORS,
             "profile outside bounded fictional routing capacity")
        need(len({(a.edge, a.side) for a in self.arcs}) == len(self.arcs),
             "ambiguous or duplicate directed edge")
        vertices = {v for a in self.arcs for v in (a.depart, a.arrive)}
        need(len(vertices) <= 64 and len({v.name for v in vertices}) ==
             len({v.xyz for v in vertices}) == len({v.s4 for v in vertices}) == len(vertices),
             "vertex identity, complete signed XY/type and physical S4 must be one-to-one")
        need(all(type(a.side) is int and a.side in (0,1) and a.depart != a.arrive and
                 type(a.length) is int and 0 < a.length < 2**19 and key_no(a.s5) and
                 (a.reciprocal_s5 is None or key_no(a.reciprocal_s5)
                  and a.s5 >> 12 != a.reciprocal_s5 >> 12)
                 for a in self.arcs), "invalid physical S5 interval or reciprocal")
        need(len({a.claim for a in self.anchors}) == len(self.anchors), "duplicate address claim")
        for anchor in self.anchors:
            need((anchor.revision, anchor.edition) == (self.revision, self.edition) and
                 0 < anchor.position < anchor.length and anchor.side in (0,1) and
                 anchor.number > 0 and key_no(anchor.s5), "invalid exact address")
            need(all((dir_.s5, dir_.rd, dir_.length, dir_.reciprocal_s5) ==
                     (anchor.s5, anchor.rd, anchor.length, None)
                     for dir_ in self.arcs if dir_.edge == anchor.edge),
                 "address cannot import owner from another S5, street, or parcel")
        need(all(2 <= len(s) <= 6 for s in self.policy.held_history),
             "unsupported bounded history")


def _qualified_policy(source, denied):
    """Decode only explicitly supported *test* holds; ambiguity holds everything."""
    nodes = {n[5]: n[0] for n in source["nodes"]}
    ways = defaultdict(list)
    for e in source["edges"]:
        ways[e[5]].append(e[0])
    incoming = set(tuple(q) for q in denied)
    legal_nodes = set(nodes.values())
    legal_edges = {e[0] for e in source["edges"]}
    need(all(len(q) == 3 and q[0] in legal_nodes and q[1] in legal_edges and
             q[2] in legal_edges for q in incoming), "invalid source/byte-derived turn")
    turns, histories, block_nodes, block_edges, all_holds, ids = (set() for _ in range(6))
    for row in source["records"]:
        if row["kind"] != "hold":
            continue
        record = row["original"]
        identity = (record["type"], record["id"], record["version"])
        need(identity not in ids, "duplicate source hold")
        ids.add(identity)
        kind, ident, version = identity
        if kind == "node" and ident in nodes:
            block_nodes.add(nodes[ident])
            continue
        if kind == "way" and ident in ways:
            block_edges.update(ways[ident])
            continue
        if kind == "relation":
            members = record["members"]
            roles = [(t,r) for t,_,r in members]
            if roles == [("way","from"),("node","via"),("way","to")]:
                frm, via, to = (q[1] for q in members)
                if via in nodes and len(ways.get(frm,())) == len(ways.get(to,())) == 1:
                    turns.add((nodes[via],ways[frm][0],ways[to][0]))
                    continue
            if (3 <= len(roles) <= 6 and roles[0] == ("way","from")
                and roles[-1] == ("way","to") and all(q == ("way","via") for q in roles[1:-1])
                and all(len(ways.get(k,())) == 1 for _,k,_ in members)):
                histories.add(tuple(ways[k][0] for _,k,_ in members))
                continue
        # No mapping for this declaration: fail all path/collocation decisions.
        all_holds.add(identity)
    return Policy(frozenset(incoming),frozenset(turns),frozenset(histories),
                  frozenset(block_nodes),frozenset(block_edges),
                  tuple(sorted(all_holds)),tuple(sorted(ids)))


def compile_model(road) -> Model:
    """Translate the exact independent byte readback, including catalog identities."""
    revision, edition, container = (road[k] for k in
        ("revision_sha256", "edition_sha256", "container_sha256"))
    source = road["source_declarations"]
    need(source["scope"] == SOURCE_SCOPE and road.get("release") == NO_GO and
         all(hash_id(k) for k in (revision, edition, container)), "only sealed Road 018 lab inputs")
    order = road["catalog_order"]
    need(len(set(order)) == len(order) and len(order) >= 2 and
         set(order) in (set(source["parcels"]),set(source["parcels"].values())),
         "wrong complete container catalog")
    peers = road["peers"]
    node_to_vertex = {}
    for s4,row in road["heads"].items():
        node = row["node"]
        need(key_no(s4) and len(row["typed_xyz"]) == 3 and node not in node_to_vertex,
             "duplicate global S4 head")
        node_to_vertex[node] = Vertex(node,tuple(row["typed_xyz"]),s4)
    owners = {}
    by_key = {}
    for o in road["owners"]:
        key = (o["edge"],o["part"])
        s5 = o["s5_key"]
        need(key not in owners and key_no(s5) and s5 not in by_key and
             s5 & 0xfff == o["ordinal"] and 0 <= s5 >> 12 < len(order),
             "foreign, duplicated or out-of-catalog physical S5")
        owners[key], by_key[s5] = o,o
    need(set(node_to_vertex) == {n[0] for n in source["nodes"]}, "missing byte-derived physical S4 head")
    need(set(peers) <= set(by_key) and all(k != v and peers.get(v)==k for k,v in peers.items()),
         "bad physical reciprocal registry")
    directions = []
    for (edge,part),o in sorted(owners.items()):
        s5 = o["s5_key"]
        length, rd, flags = (o[k] for k in ("metric","rd","flags"))
        need(rd == source["street_by_edge"][edge] and len(o["ends"])==2,
             "S5/S7 owner mismatch")
        has_remote = sum(bool(x["foreign"]) for x in o["ends"])
        need(has_remote in (0,1) and bool(has_remote) == (s5 in peers),
             "missing or excessive remote address")
        v = []
        for row in o["ends"]:
            head = node_to_vertex[row["node"]]
            need(head.xyz == tuple(row["typed_xyz"]), "S5 signed endpoint differs from actual S4")
            need((s5 >> 12 != head.s4 >> 12) == row["foreign"], "wrong atlas catalog owner")
            local_index = head.s4 & 0xfff
            need(row["foreign"] or local_index == row["ordinal"], "wrong local S4 ordinal")
            v.append(head)
        for side in (0,1):
            if o["ends"][side]["foreign"] or not flags & (0x100 << (1-side)):
                continue
            other = o["ends"][1-side]
            peer = None
            if other["foreign"]:
                peer = peers[s5]
                replica = by_key[peer]
                need(replica["edge"] == edge and
                     replica["flags"] == flags and replica["metric"] == length and replica["rd"] == rd and
                     [x["typed_xyz"] for x in replica["ends"]] == [x["typed_xyz"] for x in o["ends"]] and
                     [x["foreign"] for x in replica["ends"]] == [not x["foreign"] for x in o["ends"]] and
                     replica["ends"][1-side]["ordinal"] == v[1-side].s4 & 0xfff and
                     peer >> 12 == v[1-side].s4 >> 12, "exact typed receiving copy differs")
            directions.append(Arc(edge,side,v[side],v[1-side],length,s5,peer,rd))
    anchors = []
    proof = {p["claim"]:p for p in source["address_claims"]}
    need(len(proof)==len(source["address_claims"])==len(road["addresses"]),
         "partial address catalog versus source")
    for r in road["addresses"]:
        p = proof[r["claim"]]
        need(all(r[k] == p[k] for k in ("edge","side","number","xy","doorway_xy")),
             "S8 provenance differs")
        o = owners[(p["edge"],r["part"])]
        metric = o["metric"]
        need(o["s5_key"] == r["s5_key"] and o["ordinal"] == r["ordinal"] and
             o["rd"] == r["rd"] and o["parcel"] == r["parcel"] and
             not any(e["foreign"] for e in o["ends"]) and r["position_class"] == 4 and
             2*r["offset"] == metric, "S8 does not identify exact local singleton midpoint")
        anchors.append(Anchor(p["claim"],p["edge"],p["side"],p["number"],o["rd"],
                              o["s5_key"],r["offset"],metric,tuple(p["xy"]),revision,edition))
    return Model(tuple(directions),tuple(sorted(anchors,key=lambda x:x.claim)),
                 _qualified_policy(source,road["denied"]),revision,edition,container)


def _endpoint(model, anchor):
    need(isinstance(anchor, Anchor) and (anchor.revision,anchor.edition) ==
         (model.revision,model.edition), "foreign exact edition/revision")
    need(anchor in model.anchors, "endpoint is not an exact read-back S8 claim")


def _starts(model, start, target):
    """Initial positive moves; if goal lies on launch ray, stop on that ray."""
    out = []
    for a in model.arcs:
        if a.edge != start.edge:
            continue
        if start.edge == target.edge and ((a.side==0 and start.position < target.position)
                                         or (a.side==1 and start.position > target.position)):
            out.append((Piece(a,start.position,target.position),True))
        else:
            out.append((Piece(a,start.position,a.bounds[1]),False))
    return out


def _allowed_arc(arc, policy, holds):
    return not (holds and
        (policy.held_all or arc.edge in policy.held_edges or
         arc.depart.name in policy.held_nodes or arc.arrive.name in policy.held_nodes))


def _priority_search(model,start,target,*,holds=True):
    """Dijkstra on (full typed vertex, visited vertices, bounded edge suffix).

    Do not merge paths based only on a vertex or XY: different incoming histories
    affect the allowed outgoing moves. This is an independent toy problem, not
    an emulation of Siemens routing, its candidate score or termination rule.
    """
    policy = model.policy
    if start.identity == target.identity:
        duly_owned = any(a.edge == start.edge and _allowed_arc(a,policy,holds) for a in model.arcs)
        return () if duly_owned else None
    width = max((1,*(len(z)-1 for z in policy.held_history)))
    out = defaultdict(list)
    for a in model.arcs:
        out[a.depart].append(a)
    ordinal = count()
    queue, best, winner = [],{},None
    def consider(piece, history, prefix, seen, distance, *, terminal):
        nonlocal winner
        a = piece.arc
        if not _allowed_arc(a,policy,holds):
            return
        if history:
            triple = (a.depart.name,history[-1],a.edge)
            if a.edge == history[-1] or triple in policy.turns or holds and triple in policy.held_turns:
                return
        all_history = (*history,a.edge)
        if holds and any(all_history[-len(h):] == h for h in policy.held_history):
            return
        rows = (*prefix,piece)
        rank = (distance+piece.units,tuple(p.logical_key for p in rows))
        if terminal:
            if winner is None or rank < winner[0]:
                winner = (rank,rows)
            return
        if a.arrive in seen:
            return
        state = (a.arrive,seen|{a.arrive},all_history[-width:])
        if state in best and best[state] <= rank:
            return
        need(len(best)<MAX_STATES or state in best,"state budget exhausted; comparison held")
        best[state] = rank
        heapq.heappush(queue,(rank,next(ordinal),state,rows))
    for row,terminal in _starts(model,start,target):
        consider(row,(),(),frozenset(),0,terminal=terminal)
    while queue:
        rank,_,state,rows = heapq.heappop(queue)
        if rank != best[state]:
            continue
        if winner is not None and rank[0] >= winner[0][0]:
            break
        v,seen,history = state
        for a in out[v]:
            if a.edge == target.edge:  # including a return to the same one-way owner
                consider(Piece(a,a.bounds[0],target.position),history,rows,seen,rank[0],terminal=True)
            elif a.edge != start.edge:
                consider(Piece(a,*a.bounds),history,rows,seen,rank[0],terminal=False)
    return None if winner is None else winner[1]


def _enumerating_oracle(model,start,target,*,holds=True):
    """Independently enumerate complete candidate prefixes then filter full paths.

    No suffix-state coalescing, priority, or incumbent cutoff; tuple rows are
    evaluated against the full history and guards. The two algorithms share
    model readback, not transition/filter/termination code.
    """
    p = model.policy
    if holds and p.held_all:
        return None
    turn = p.turns | p.held_turns if holds else p.turns
    explored = 0
    optimal = None
    unique_spot = start.identity == target.identity
    def clean(pieces):
        ar = tuple(q.arc for q in pieces)
        if any(x.arrive != y.depart or x.edge == y.edge or
               (x.arrive.name,x.edge,y.edge) in turn for x,y in zip(ar,ar[1:])):
            return False
        if not holds:
            return True
        if any(a.edge in p.held_edges or a.depart.name in p.held_nodes or
               a.arrive.name in p.held_nodes for a in ar):
            return False
        ids = tuple(x.edge for x in ar)
        return not any(ids[i:i+len(h)] == h for h in p.held_history
                       for i in range(len(ids)-len(h)+1))
    def note(rows):
        nonlocal optimal
        if not clean(rows):
            return
        rank = (sum(abs(q.first-q.last) for q in rows),tuple(q.logical_key for q in rows))
        if optimal is None or rank<optimal[0]:
            optimal = (rank,rows)
    stack = []
    for a in model.arcs:
        if a.edge != start.edge:
            continue
        first,last = a.bounds
        if unique_spot:
            if clean((Piece(a,first,last),)):
                return ()
        elif a.edge == target.edge and abs(target.position-last) < abs(start.position-last):
            note((Piece(a,start.position,target.position),))
        else:
            stack.append(((Piece(a,start.position,last),),(a.arrive,)))
    while stack:
        rows,visited = stack.pop()
        explored += 1
        need(explored<=MAX_STATES,"independent enumerator exhausted; comparison held")
        for a in reversed(model.arcs):
            if a.depart != visited[-1]:
                continue
            if a.edge == target.edge:
                note((*rows,Piece(a,a.bounds[0],target.position)))
            elif a.edge != start.edge and a.arrive not in visited:
                following = (*rows,Piece(a,*a.bounds))
                # Safe pruning of illegal prefixes; applies full-history predicate.
                if clean(following):
                    stack.append((following,(*visited,a.arrive)))
    return None if optimal is None else optimal[1]


def _compare(model,start,target,*,holds=True):
    x = _priority_search(model,start,target,holds=holds)
    y = _enumerating_oracle(model,start,target,holds=holds)
    need(x == y, "independent finite product-state and exhaustive routes differ")
    return x


def compare_anchors(model,start,target):
    """Return only constrained routes, never the path admitted by relaxing a hold."""
    _endpoint(model,start)
    _endpoint(model,target)
    rows = _compare(model,start,target)
    if rows is None:
        if model.policy.held_all:
            return "HELD_UNMAPPED_SOURCE_RULE",None
        relaxed = _compare(model,start,target,holds=False)
        return ("HELD_RULE_EXCLUDES_WITNESS" if relaxed is not None else
                "NO_ADMISSIBLE_PATH_IN_DECLARED_DOMAIN"),None
    return ("COINCIDENT_EXACT_S8_POSITION" if not rows else "FICTIONAL_METRIC_WITNESS"),rows


def report_layout(road):
    model = compile_model(road)
    trials = []
    for start in model.anchors:
        for target in model.anchors:
            status,rows = compare_anchors(model,start,target)
            trials.append(dict(source=start.report(),target=target.report(),status=status,
                row_count=None if rows is None else len(rows),
                clipped_stored_metric_units=None if rows is None else sum(x.units for x in rows),
                full_edge_length_sum=None if not rows else sum(x.arc.length for x in rows),
                edge_pieces=None if rows is None else [x.report() for x in rows]))
    return dict(schema=SCHEMA, release=NO_GO, profile_graph_revision_sha256=model.revision,
                disabled_edition_sha256=model.edition, container_sha256=model.container,
                directed_logical_edges=len(model.arcs), exact_s8_inputs=len(model.anchors),
                held_source_identities=[list(x) for x in model.policy.source_holds],
                scope="constrained fictional positive metric; full typed vertices; partial S8; "
                      "no repeated typed vertices; no consecutive same-edge reversal",
                witnesses=trials, native_SetDestination=False, native_RouteCalculation=False,
                native_route_finalization=False, gates_promoted=[],media_created=False)


def logical_projection(doc):
    return [(x["source"]["claim"],x["target"]["claim"],x["status"],x["clipped_stored_metric_units"],
             None if x["edge_pieces"] is None else [
                (r["logical_edge"],r["direction_side"],r["typed_departure"],r["typed_arrival"],
                 r["first_offset"],r["last_offset"],r["clipped_piece_units"]) for r in x["edge_pieces"]])
            for x in doc["witnesses"]]


def run(a, b):
    """Compare two genuinely different physical layouts of one fictional topology."""
    aa, bb = (compile_model(q) for q in (a,b))
    left,right = (report_layout(q) for q in (a,b))
    need(a["source_declarations"] == b["source_declarations"] and
         left["container_sha256"] != right["container_sha256"] and
         left["disabled_edition_sha256"] != right["disabled_edition_sha256"] and
         left["profile_graph_revision_sha256"] != right["profile_graph_revision_sha256"],
         "comparison needs distinct physical editions of one exact source")
    need(logical_projection(left) == logical_projection(right) and
         left["held_source_identities"] == right["held_source_identities"],
         "physical reindex changed route metric, orientation, or refusal")
    akeys = {(r.edge,r.side):(r.s5,r.reciprocal_s5) for r in aa.arcs}
    bkeys = {(r.edge,r.side):(r.s5,r.reciprocal_s5) for r in bb.arcs}
    need(akeys.keys()==bkeys.keys() and any(akeys[k]!=bkeys[k] for k in akeys),
         "physical key differential was not exercised")
    if aa.anchors:
        # Actual cross-edition S8 row negative, even if logical inputs match.
        try:
            compare_anchors(aa,aa.anchors[0],bb.anchors[0])
        except ValueError as exc:
            need(str(exc)=="foreign exact edition/revision","wrong mixed S8 rejection reason")
        else:
            raise ValueError("mixed disabled edition accepted")
    return dict(schema=SCHEMA, release=NO_GO, layouts={"A":left,"B":right},
                logical_projection_sha256=digest(logical_projection(left)),
                typed_s5_owner_or_reciprocal_changed=sum(akeys[k]!=bkeys[k] for k in akeys),
                foreign_edition_s8_rejected=bool(aa.anchors),
                independent_algorithms_agree=True, gates_promoted=[],media_created=False)



def paper_control(report, a, b, control):
    """Causal named topology checks, separate from general pair enumeration."""
    if control == "shared":
        wanted = {"WEST_EVEN","WEST_ODD","ORCHARD_EVEN","THROUGH_EVEN"}
        for layout in report["layouts"].values():
            rows = {(w["source"]["claim"],w["target"]["claim"]):w for w in layout["witnesses"]}
            need(set(rows)=={(i,j) for i in wanted for j in wanted},"wrong shared fixture")
            f=rows["WEST_EVEN","THROUGH_EVEN"]
            x=rows["WEST_ODD","THROUGH_EVEN"]
            bkw=rows["THROUGH_EVEN","WEST_EVEN"]
            hold=rows["ORCHARD_EVEN","THROUGH_EVEN"]
            need(f["clipped_stored_metric_units"]==x["clipped_stored_metric_units"]==4329 and
                 f["full_edge_length_sum"]==5735 and
                 [row["clipped_piece_units"] for row in f["edge_pieces"]]==[1041,1096,913,914,365] and
                 [row["logical_edge"] for row in f["edge_pieces"]
                     if row["reciprocal_physical_s5"] is not None]==["BLUE","GREEN"] and
                 bkw["status"]=="NO_ADMISSIBLE_PATH_IN_DECLARED_DOMAIN" and
                 hold["status"]=="HELD_RULE_EXCLUDES_WITNESS" and hold["edge_pieces"] is None,
                 "shared route, clipping or refusal no longer causal")
        return dict(control=control, expected_historical_metric=4329,
                    same_length_after_full_container_key_rebind=True,
                    two_reciprocal_seams_counted_once=True,unsupported_via_way_never_renders_route=True)
    need(control=="bridge","unknown named fictional control")
    controls=[]
    for wire in (a,b):
        model=compile_model(wire)
        source=wire["source_declarations"]
        way_id={e[0]:e[5] for e in source["edges"]}
        by_way={i:k for k,i in way_id.items()}
        anchors={x.claim:x for x in model.anchors}
        need(set(anchors)=={"WEST_DOOR","EAST_DOOR"} and len(by_way)==len(way_id)==8,
             "wrong exact new fictional OSM topology")
        west,east=(anchors[k] for k in ("WEST_DOOR","EAST_DOOR"))
        fw=compare_anchors(model,west,east)[1]
        bw=compare_anchors(model,east,west)[1]
        need(fw is not None and bw is not None and
             tuple(way_id[p.arc.edge] for p in fw)==(101,102,104,105,106) and
             tuple(way_id[p.arc.edge] for p in bw)==(106,103,101) and
             sum(p.units for p in fw)==2335 and sum(p.units for p in bw)==1461 and
             [way_id[p.arc.edge] for p in fw if p.arc.reciprocal_s5 is not None]==[104] and
             [way_id[p.arc.edge] for p in bw if p.arc.reciprocal_s5 is not None]==[103],
             "controlled one-way and turn-detour hypothesis differs")
        turn=[t for t in model.policy.turns if t[1:]==(by_way[101],by_way[103])]
        need(len(turn)==1,"missing exact one-direction byte-derived turn")
        relaxed=replace(model,policy=replace(model.policy,turns=model.policy.turns-{turn[0]}))
        other=_compare(relaxed,west,east)
        need(other is not None and tuple(way_id[p.arc.edge] for p in other)==(101,103,106)
             and sum(p.units for p in other)==1461,
             "turn-mask causal negative would not select forbidden shorter corridor")
        x,y=({q["node"]:q for q in wire["heads"].values()}[key] for key in ("N2","N8"))
        need(x["typed_xyz"][:2]==y["typed_xyz"][:2] and x["typed_xyz"][2]!=y["typed_xyz"][2],
             "grade separation needs actual equal XY and unequal signed type")
        controls.append(dict(layout=wire["layout"],shorter_forward_candidate_denied=True,
                      forward_metric=2335, reverse_metric=1461,
                      counterfactual_metric_only_stored_units=1461,
                      excluded_candidate_never_written_as_route=True,
                      typed_equal_xy_levels_disagree=True,source_way_order_forward=[101,102,104,105,106],
                      retained_unrepresented_source_rules=[list(q) for q in model.policy.source_holds]))
    return dict(control=control,independent_osm_xml_topology=controls)

def main():
    p = ArgumentParser(description=__doc__)
    p.add_argument("--repo",required=True,type=Path)
    p.add_argument("--a",required=True,type=Path)
    p.add_argument("--b",required=True,type=Path)
    p.add_argument("--control",choices=("shared","bridge"))
    ns = p.parse_args()
    try:
        sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"road"))
        from mp0_container_018 import open_profile
        a,b=(open_profile(q,base17=ns.repo) for q in (ns.a,ns.b))
        report = run(a,b)
        if ns.control:
            report["named_causal_control"]=paper_control(report,a,b,ns.control)
    except (OSError,ValueError,KeyError,IndexError,ImportError) as exc:
        p.exit(2,"OMEGA 018 navigation comparison held: "+str(exc)+"\n")
    print(json.dumps(report,sort_keys=True,indent=2,ensure_ascii=True))


if __name__ == "__main__":
    main()
