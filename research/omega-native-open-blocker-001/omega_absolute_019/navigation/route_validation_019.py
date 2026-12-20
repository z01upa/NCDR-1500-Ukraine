"""Independent audit of typed, fictional, held MP0 route results.

Complete positive paths must bind to readback physical keys and be independently
ranked. A false no-path claim is rejected rather than trusted as an empty buffer.
No native execution, OEM cost, time or acceptance claims.
"""
from collections import defaultdict
from dataclasses import dataclass
from fractions import Fraction
import json
import re

NO_GO = "BLOCKER 001 / NO_GO"
SCOPE = "FICTIONAL DECODED ROAD TRANSACTION; NON_DRIVABLE"
FOUND = "FICTIONAL_METRIC_WITNESS"
SAME = "COINCIDENT_EXACT_S8_POSITION"
NO_PATH = "NO_ADMISSIBLE_PATH_IN_DECLARED_DOMAIN"
HELD = "HELD_RULE_EXCLUDES_WITNESS"
UNMAPPED = "HELD_UNMAPPED_SOURCE_RULE"
REPORT_SCHEMA = "omega018-exact-disabled-container-route-differential-v1"
LIMIT = 65_536


def need(test, text):
    if not test:
        raise ValueError(text)


def physical(v):
    return type(v) is int and 0 <= v < (1 << 31)


def tagged(v):
    return len(v) == 3 and all(type(n) is int for n in v)


def sha_text(v):
    return type(v) is str and re.fullmatch("[a-f0-9]{64}", v) is not None


@dataclass(frozen=True)
class Arc:
    edge: str
    side: int
    key: int
    peer: int | None
    rd: int
    length: int
    head: int
    tail: int
    xy0: tuple
    xy1: tuple

    @property
    def begin(self):
        return self.length if self.side else 0

    @property
    def finish(self):
        return 0 if self.side else self.length


class Readback:
    def __init__(self, road):
        self.identity = tuple(road[k] for k in ("revision_sha256", "edition_sha256", "container_sha256"))
        src = road["source_declarations"]
        need(road.get("release") == NO_GO and src["scope"] == SCOPE and
             all(sha_text(s) for s in self.identity), "held fictional MP0 with exact identity required")
        need(2 <= len(road["catalog_order"]) <= 24, "fictional catalog outside independent bound")
        head_by_name = {}
        self.node_name = {}
        for k, row in road["heads"].items():
            node, xyz = row["node"], row["typed_xyz"]
            need(physical(k) and tagged(xyz) and node not in head_by_name and
                 (k >> 12) == row["parcel"] and
                 (k >> 12) < len(road["catalog_order"]), "invalid physical typed head")
            head_by_name[node] = (k, tuple(xyz))
            self.node_name[k] = node
        need(set(head_by_name) == {n[0] for n in src["nodes"]} and
             len({xyz for _,xyz in head_by_name.values()}) == len(head_by_name) <= 64,
             "aliased physical typed head")

        owners = {v["s5_key"]:v for v in road["owners"]}
        peers = road["peers"]
        need(len(owners) == len(road["owners"]) and
             set(peers) <= set(owners) and
             all(v in owners and peers.get(v) == k and k != v and
                 k >> 12 != v >> 12 for k,v in peers.items()), "invalid exact S5 pairing")
        self.arcs = {}
        self.out = defaultdict(list)
        self.on = defaultdict(list)
        for k, o in owners.items():
            ends, edge = o["ends"], o["edge"]
            length, flags, rd = o["metric"], o["flags"], o["rd"]
            need(physical(k) and k >> 12 == o["parcel"] < len(road["catalog_order"]) and
                 (k & 4095) == o["ordinal"] and
                 len(ends)==2 and type(length) is int and 0<length<2**19 and type(flags) is int and
                 src["street_by_edge"][edge] == rd, "unbound physical edge")
            foreign = tuple(r["foreign"] for r in ends)
            need(all(type(x) is bool for x in foreign) and sum(foreign) <= 1 and
                 (any(foreign) == (k in peers)), "edge copy does not bind to reciprocal")
            both = []
            for item in ends:
                i, xyz = head_by_name[item["node"]]
                need(xyz == tuple(item["typed_xyz"]) and
                     item["foreign"] == (k >> 12 != i >> 12) and
                     (item["foreign"] or (i & 4095) == item["ordinal"]),
                     "physical S5 endpoint disagrees with signed S4")
                both.append((i,xyz))
            if k in peers:
                other = owners[peers[k]]
                need((other["metric"],other["flags"],other["edge"],other["rd"]) ==
                     (length,flags,edge,rd) and
                     [i["node"] for i in other["ends"]] == [i["node"] for i in ends] and
                     [tuple(i["typed_xyz"]) for i in other["ends"]] == [i[1] for i in both] and
                     tuple(i["foreign"] for i in other["ends"]) ==
                     tuple(not i for i in foreign), "nonreciprocal typed S5 replica")
            for side in (0,1):
                if foreign[side] or not (flags >> (9-side)) & 1:
                    continue
                (a,x),(b,y) = both[side],both[side^1]
                need(a != b and (edge,side) not in self.arcs, "self-loop or ambiguous directed S5")
                arc = Arc(edge,side,k,peers.get(k),rd,length,a,b,x,y)
                self.arcs[edge,side] = arc
                self.out[a].append(arc)
                self.on[edge].append(arc)
        need(0 < len(self.arcs) <= 128, "independent directed arc capacity exceeded")

        claims = {q["claim"]:q for q in src["address_claims"]}
        self.anchors = {}
        for q in road["addresses"]:
            o = owners[q["s5_key"]]
            need(q["claim"] in claims and q["claim"] not in self.anchors and
                 all(q[n] == claims[q["claim"]][n] for n in ("edge", "number", "side", "xy", "doorway_xy")) and
                 (q["edge"],q["rd"],q["parcel"],q["ordinal"]) ==
                 (o["edge"],o["rd"],o["parcel"],o["ordinal"]) and
                 all(not e["foreign"] for e in o["ends"]) and
                 type(q["side"]) is int and q["side"] in (0,1) and
                 type(q["number"]) is int and q["number"] > 0 and
                 q["position_class"] == 4 and 2*q["offset"] == o["metric"],
                 "detached S8 assertion does not bind to exact local midpoint")
            self.anchors[q["claim"]] = q
        need(self.anchors.keys() == claims.keys() and
             len(claims) == len(src["address_claims"]) <= 16, "missing or ambiguous S8 claim")
        self.hard_turn = frozenset(tuple(r) for r in road["denied"])
        self.held_turn, self.via, self.nodes, self.edges, self.unknown, self.hold_ids = (
            set() for _ in range(6))
        way = defaultdict(list)
        for row in src["edges"]:
            way[row[5]].append(row[0])
        node = {row[5]:row[0] for row in src["nodes"]}
        for record in (q["original"] for q in src["records"] if q["kind"] == "hold"):
            kind,k,version = (record[n] for n in ("type","id","version"))
            ident = (kind,k,version)
            need(ident not in self.hold_ids, "duplicate unresolved material policy")
            self.hold_ids.add(ident)
            if kind == "node" and k in node:
                self.nodes.add(node[k])
            elif kind == "way" and k in way:
                self.edges.update(way[k])
            elif kind == "relation":
                seq = record["members"]
                tags = [(r[0],r[2]) for r in seq]
                ids = [r[1] for r in seq]
                if tags == [("way","from"),("node","via"),("way","to")] and ids[1] in node and (
                    len(way[ids[0]]) == len(way[ids[2]]) == 1
                ):
                    self.held_turn.add((node[ids[1]],way[ids[0]][0],way[ids[2]][0]))
                elif 3 <= len(tags) <= 6 and tags == [
                    ("way","from"), *([("way","via")]*(len(tags)-2)), ("way","to")
                ] and all(len(way[i]) == 1 for i in ids):
                    self.via.add(tuple(way[i][0] for i in ids))
                else:
                    self.unknown.add(ident)
            else:
                self.unknown.add(ident)

    def permit(self, arc, suffix, *, hold):
        if hold and (self.unknown or arc.edge in self.edges or
                     self.node_name[arc.head] in self.nodes or self.node_name[arc.tail] in self.nodes):
            return False
        if suffix:
            t = (self.node_name[arc.head],suffix[-1],arc.edge)
            if suffix[-1] == arc.edge or t in self.hard_turn or (hold and t in self.held_turn):
                return False
            if hold and any((*suffix,arc.edge)[-len(b):] == b for b in self.via):
                return False
        return True

    @staticmethod
    def pin(q):
        return dict(claim=q["claim"],edge=q["edge"],number=q["number"],s8_roadside=q["side"],
                    owner_s5=q["s5_key"],rd=q["rd"],stored_position=q["offset"])


def position(a,p):
    u,v = (a.xy1,a.xy0) if a.side else (a.xy0,a.xy1)
    return tuple(round(Fraction((a.length-p)*x+p*y,a.length)) for x,y in zip(u[:2],v[:2]))


def row_report(a, lo, hi):
    return dict(logical_edge=a.edge,direction_side=a.side,physical_s5=a.key,
                reciprocal_physical_s5=a.peer,rd=a.rd,
                physical_departure_s4=a.head,physical_arrival_s4=a.tail,
                typed_departure=list(a.xy0),typed_arrival=list(a.xy1),
                first_offset=lo,last_offset=hi,stored_full_edge_units=a.length,
                clipped_piece_units=abs(hi-lo))


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")


def assert_exact(a,b,text):
    need(canonical(a) == canonical(b), text)


def audit_candidate(g, source, target, pieces, rank):
    """Check serialized rows, including typed continuity and exact clipping."""
    need(isinstance(pieces,list) and 1<=len(pieces)<=65,"positive path needs a bounded row sequence")
    history, seen, last, strokes, keys, distance, whole = (),set(),None,[],[],0,0
    for i,row in enumerate(pieces):
        side = row["direction_side"]
        need(type(side) is int and (row["logical_edge"],side) in g.arcs,
             "candidate traverses nonpermitted direction")
        a = g.arcs[row["logical_edge"],side]
        final = i == len(pieces)-1
        begin = source["offset"] if i == 0 else a.begin
        end = target["offset"] if final else a.finish
        need((i != 0 or (a.edge,a.key) == (source["edge"],source["s5_key"])) and
             (not final or (a.edge,a.key) == (target["edge"],target["s5_key"])) and
             (i == 0 or a.edge != source["edge"] or final) and
             (final or a.edge != target["edge"] or i == 0) and
             (end > begin if side == 0 else end < begin),
             "edge clipping or endpoint owner changed")
        need(last is None or last == a.head, "route uses noncontiguous signed S4 heads")
        need(g.permit(a,history,hold=True),"candidate traverses a turn, barrier or held history")
        if not final:
            need(a.tail not in seen,"candidate repeats a typed interior vertex")
            seen.add(a.tail)
        assert_exact(row, row_report(a,begin,end), "candidate physical key, metric, offsets, or signed endpoint changed")
        history += (a.edge,)
        last = a.tail
        distance += abs(end-begin)
        whole += a.length
        keys.append((a.edge,side,begin,end))
        strokes.append((position(a,begin),position(a,end)))
    need(strokes[0][0] == tuple(source["xy"]) and strokes[-1][1] == tuple(target["xy"]) and
         all(a[1] == b[0] for a,b in zip(strokes,strokes[1:])),
         "exact S8 coordinate and typed stroke readback disagree")
    need(rank == (distance,tuple(keys)), "positive path is not independent deterministic winner")
    return strokes, distance, whole


def search(g, s, t, *, hold):
    """Independent prefix walk with metric lower bound, no memoization."""
    if hold and g.unknown:
        return None
    start, end = s["edge"], t["edge"]
    p,q=s["offset"],t["offset"]
    if (start,s["s5_key"],p,s["xy"]) == (end,t["s5_key"],q,t["xy"]):
        return (0,()) if any(g.permit(a,(),hold=hold) for a in g.on[start]) else None
    best, todo, seen_count = None,[],0
    def terminal(steps, delta):
        nonlocal best
        score=(delta,steps)
        if best is None or score < best:
            best = score
    for a in g.on[start]:
        if g.permit(a,(),hold=hold):
            if start==end and (p < q if a.side==0 else p > q):
                terminal(((start,a.side,p,q),),abs(p-q))
            else:
                todo.append((a.tail, frozenset((a.tail,)), ((start,a.side,p,a.finish),),
                             (start,),abs(a.finish-p)))
    while todo:
        v, visited, steps, traversed, distance = todo.pop()
        seen_count+=1
        need(seen_count<=LIMIT,"independent prefix capacity exceeded; no decision admitted")
        if best is not None and distance >= best[0]:
            continue
        for a in g.out[v]:
            if not g.permit(a,traversed,hold=hold):
                continue
            if a.edge == end:
                terminal((*steps,(end,a.side,a.begin,q)),distance+abs(q-a.begin))
            elif a.edge != start and a.tail not in visited:
                todo.append((a.tail, visited | {a.tail}, (*steps,(a.edge,a.side,a.begin,a.finish)),
                             (*traversed,a.edge),distance+a.length))
    return best


def audit_layout(road, layout):
    g = Readback(road)
    need(layout["schema"] == REPORT_SCHEMA and layout["release"] == NO_GO and
         layout["gates_promoted"] == [] and all(layout[k] is False for k in (
         "native_SetDestination", "native_RouteCalculation", "native_route_finalization", "media_created")),
         "nonlaboratory route claim refused")
    assert_exact([layout[k] for k in ("profile_graph_revision_sha256","disabled_edition_sha256",
                                     "container_sha256")], list(g.identity), "candidate belongs to another exact MP0")
    assert_exact(layout["exact_s8_inputs"],len(g.anchors),"incomplete S8 decision domain")
    assert_exact(layout["directed_logical_edges"],len(g.arcs),"directed byte readback domain differs")
    assert_exact(layout["held_source_identities"],[list(t) for t in sorted(g.hold_ids)],"unrepresented policy was lost")
    ws=layout["witnesses"]
    need(type(ws) is list and len(ws)==len(g.anchors)**2,"unordered decision set is incomplete")
    out={}
    for w in ws:
        pair=tuple(w[d]["claim"] for d in ("source","target"))
        need(pair not in out and all(a in g.anchors for a in pair),"duplicate or unverified queried S8")
        s,t=(g.anchors[a] for a in pair)
        assert_exact(w["source"],g.pin(s),"source claim does not bind to S8")
        assert_exact(w["target"],g.pin(t),"target claim does not bind to S8")
        best=search(g,s,t,hold=True)
        strokes=()
        if best is None:
            status = UNMAPPED if g.unknown else (HELD if search(g,s,t,hold=False) is not None else NO_PATH)
            values=(None,None,None,None)
        elif not best[1]:
            status, values = SAME, ([],0,0,None)
        else:
            status=FOUND
            strokes,distance,whole=audit_candidate(g,s,t,w["edge_pieces"],best)
            values=(w["edge_pieces"],len(strokes),distance,whole)
        assert_exact(w["status"],status,"candidate status differs from independent typed search")
        assert_exact([w[k] for k in ("edge_pieces","row_count","clipped_stored_metric_units","full_edge_length_sum")],
                     list(values),"candidate output area or metrics disagree")
        out[pair]={"status":status,"witness":w,"strokes":strokes,
                   "logical":best[1] if best is not None else None}
    return out


def audit_route(pairs, report):
    need(report["release"] == NO_GO and report["gates_promoted"] == [] and report["media_created"] is False and
         report["schema"]==REPORT_SCHEMA and report["independent_algorithms_agree"] is True and
         set(report["layouts"]) == {x.upper() for x in pairs} and set(pairs)=={"a","b"},
         "wrong source reports or missing independent layouts")
    seen={k:audit_layout(v[0],report["layouts"][k.upper()]) for k,v in sorted(pairs.items())}
    a,b=seen["a"],seen["b"]
    logical=lambda view: {k:(x["status"],x["logical"],x["strokes"]) for k,x in view.items()}
    need(logical(a) == logical(b) and
         pairs["a"][0]["source_declarations"]==pairs["b"][0]["source_declarations"] and
         all(pairs["a"][0][k]!=pairs["b"][0][k] for k in (
             "revision_sha256","edition_sha256","container_sha256")),
         "logical route or source changed under physical edition permutation")
    return seen
