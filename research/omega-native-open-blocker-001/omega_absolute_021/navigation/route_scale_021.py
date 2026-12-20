"""Bounded exact-readback metric routing; fictional held MP0 only, never Siemens."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from fractions import Fraction
from heapq import heappop, heappush
from itertools import count, product
import json
import re
from struct import pack
import zlib

NO_GO = "BLOCKER 001 / NO_GO"
SCOPE = "FICTIONAL DECODED ROAD TRANSACTION; NON_DRIVABLE"
SCHEMA = "omega021-scalable-held-route-v1"
FOUND = "FICTIONAL_METRIC_WITNESS"
SAME = "COINCIDENT_EXACT_S8_POSITION"
NO_PATH = "NO_ADMISSIBLE_PATH_IN_DECLARED_DOMAIN"
HELD = "HELD_RULE_EXCLUDES_WITNESS"
UNMAPPED = "HELD_UNMAPPED_SOURCE_RULE"
LIMIT = "HELD_ROUTE_WORK_BOUND"
CYCLIC = "HELD_CYCLIC_CONTINUATION_UNCERTIFIED"
ID = ("revision_sha256", "edition_sha256", "container_sha256")
MAX_PARCELS, MAX_RECORDS, MAX_QUERY = 512, 65_536, 256
MAX_STATES, MAX_MOVES, MAX_HEAP = 131_072, 2_097_152, 262_144
TURNS = {"no_left_turn", "no_right_turn", "no_straight_on", "no_u_turn"}
START, STOP = (), (None,)


def need(condition, why):
    if not condition:
        raise ValueError(why)


def wire(x):
    return (json.dumps(x, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("ascii")


def typed(x):
    return len(x) == 3 and all(type(v) is int for v in x)


@dataclass(frozen=True, slots=True)
class Arc:
    edge: str
    side: int
    key: int
    peer: int | None
    rd: int
    length: int
    head: int
    tail: int
    first: tuple[int, int, int]
    last: tuple[int, int, int]

    @property
    def begin(self):
        return self.length if self.side else 0

    @property
    def finish(self):
        return 0 if self.side else self.length

    def row(self, lo, hi):
        return dict(logical_edge=self.edge, direction_side=self.side,
                    physical_s5=self.key, reciprocal_physical_s5=self.peer, rd=self.rd,
                    physical_departure_s4=self.head, physical_arrival_s4=self.tail,
                    typed_departure=list(self.first), typed_arrival=list(self.last),
                    first_offset=lo, last_offset=hi, stored_full_edge_units=self.length,
                    clipped_piece_units=abs(hi-lo))

    def xy(self, pos):
        a,b = (self.last,self.first) if self.side else (self.first,self.last)
        return tuple(round(Fraction((self.length-pos)*x+pos*y, self.length))
                     for x,y in zip(a[:2],b[:2]))


class Capacity(ValueError):
    """A bounded search ended without a proof, never a no-path finding."""


class RouteGraph:
    """Use only a fresh mp0_container_018.read_profile result, never a loose manifest."""
    def __init__(self, road):
        self.identity = {k:road[k] for k in ID}
        src, b = road["source_declarations"], road["binding"]
        need(road["release"] == NO_GO and src["scope"] == SCOPE and b["release"] == NO_GO and
             all(type(v) is str and re.fullmatch("[0-9a-f]{64}",v) and b[k]==v
                 for k,v in self.identity.items()),
             "exact held fictional wire readback required")
        order = road["catalog_order"]
        need(2 <= len(order) <= MAX_PARCELS and len(set(order)) == len(order) and
             list(order) == b["catalog_order"] and set(order) == set(src["parcels"]),
             "bounded exact parcel catalog required")
        self.parcels = len(order)
        self.nodes = {}
        heads = {}
        src_nodes = {r[0]: r for r in src["nodes"]}
        src_edges = {r[0]: r for r in src["edges"]}
        need(0 < len(road["owners"]) <= MAX_RECORDS and 0 < len(road["heads"]) <= MAX_RECORDS
             and len(road["addresses"]) <= MAX_QUERY
             and len(src_nodes)==len(src["nodes"]) and len(src_edges)==len(src["edges"]),
             "bounded exact S4/S5/S8 catalog required")
        need(b["source"] == src and b["owners"] == road["owners"] and b["addresses"] == road["addresses"]
             and b["heads"] == [dict(s4_key=k, **x) for k,x in sorted(road["heads"].items())]
             and b["peers"] == [list(t) for t in sorted(road["peers"].items())],
             "detached held road readback")
        xyz_seen = set()
        for key, r in road["heads"].items():
            name, xyz = r["node"], tuple(r["typed_xyz"])
            need(type(key) is int and key >= 0 and key>>12 == r["parcel"] < self.parcels
                 and typed(xyz) and name not in heads and xyz not in xyz_seen and name in src_nodes
                 and (order[key>>12], *xyz) == tuple(src_nodes[name][1:5]),
                 "duplicate, moved or mistyped S4")
            heads[name] = (key,xyz)
            self.nodes[key] = name
            xyz_seen.add(xyz)
        need(heads.keys() == src_nodes.keys(), "incomplete physical S4 catalog")
        owners = {q["s5_key"]:q for q in road["owners"]}
        peer = road["peers"]
        need(len(owners)==len(road["owners"]) and set(peer)<=set(owners) and
             all(v in owners and peer.get(v)==k and k>>12!=v>>12 for k,v in peer.items()),
             "nonreciprocal physical S5 map")
        self.arcs = {}
        self.out = defaultdict(list)
        self.on = defaultdict(list)
        cells = defaultdict(set)
        self.geometry = {}
        marker = set()
        for key,o in owners.items():
            edge,ends,rd,n,flags = (o[k] for k in ("edge","ends","rd","metric","flags"))
            need(type(key) is int and key>=0 and key>>12==o["parcel"]<self.parcels and
                 key&4095==o["ordinal"] and order[key>>12]==o["part"] and
                 edge in src_edges and [e["node"] for e in ends] == list(src_edges[edge][1:3]) and
                 type(n) is int and 0<n<2**19 and type(flags) is int and
                 rd==src["street_by_edge"][edge], "S5/S7 owner, endpoints or metric disagree")
            foreign = tuple(e["foreign"] for e in ends)
            need(all(type(x) is bool for x in foreign) and sum(foreign)==int(key in peer),
                 "wrong local/foreign S5 directions")
            need(o["part"] not in cells[edge], "ambiguous S5 in one parcel")
            cells[edge].add(o["part"])
            v = []
            for e in ends:
                index,xyz = heads[e["node"]]
                need(xyz==tuple(e["typed_xyz"]) and e["foreign"]==(index>>12!=key>>12) and
                     (e["foreign"] or e["ordinal"]==index&4095), "S5 is not attached to typed S4")
                v.append((index,xyz))
            need(v[0][0]!=v[1][0], "unexpected self-loop S5")
            g = tuple(x for _,x in v)
            if edge not in self.geometry:
                self.geometry[edge] = g
            if key in peer:
                z = owners[peer[key]]
                need((z["edge"],z["metric"],z["flags"],z["rd"]) == (edge,n,flags,rd) and
                     tuple(x["foreign"] for x in z["ends"]) == tuple(not x for x in foreign) and
                     [x["node"] for x in z["ends"]] == [x["node"] for x in ends],
                     "physical seam changes edge or directed semantics")
            for side in (0,1):
                if not (flags & (0x200>>side)):
                    marker.add((edge,side,o["part"]))
                    continue
                if foreign[side]:
                    continue
                (a,u),(z,w) = v[side],v[side^1]
                arc = Arc(edge,side,key,peer.get(key),rd,n,a,z,u,w)
                need((edge,side) not in self.arcs, "duplicate logical direction")
                self.arcs[edge,side] = arc
                self.out[a].append(arc)
                self.on[edge].append(arc)
        need(set(cells)==set(src_edges) and all(
            parts == {src_nodes[n][1] for n in src_edges[e][1:3]} for e,parts in cells.items()),
             "S5 copies do not cover exact source parcel owners")
        need(marker == {tuple(t) for t in road["veto"]}, "direction bits differ from decoded vetoes")
        self.seams = len(peer)//2
        self.typed_xy_collisions = len(xyz_seen) - len({(x,y) for x,y,_ in xyz_seen})
        self.anchors = {}
        claims = {q["claim"]:q for q in src["address_claims"]}
        need(len(claims)==len(src["address_claims"])==len(road["addresses"]),
             "incomplete or duplicate exact addresses")
        for q in road["addresses"]:
            name, edge = q["claim"], q["edge"]
            p,o = claims[name],owners[q["s5_key"]]
            off = q["offset"]
            need(name not in self.anchors and all(q[k]==p[k] for k in
                 ("edge","number","side","xy","doorway_xy")) and
                 all(q[k]==o[k] for k in ("edge","rd","part","parcel","ordinal")) and
                 all(not x["foreign"] for x in o["ends"]) and type(off) is int and
                 q["position_class"]==4 and 0<off<o["metric"] and off*2==o["metric"] and
                 type(q["side"]) is int and q["side"] in (0,1) and
                 type(q["number"]) is int and q["number"]>0 and
                 all(a.xy(off)==tuple(q["xy"]) for a in self.on[edge]),
                 "S8 does not bind to an exact local midpoint on this edition")
            self.anchors[name] = dict(q)
        self.hard = {tuple(x) for x in road["denied"]}
        need(all(v in heads and a in src_edges and z in src_edges and
                 v in src_edges[a][1:3] and v in src_edges[z][1:3] for v,a,z in self.hard),
             "decoded turn does not meet typed vertex")
        self.hold_nodes, self.hold_edges, self.hold_turns = set(),set(),set()
        self.hold_ids, self.unknown = set(),set()
        patterns = set()
        ways = defaultdict(list)
        nodes = {row[5]:row[0] for row in src["nodes"]}
        for e in src["edges"]:
            ways[e[5]].append(e[0])
        for row in src["records"]:
            if row["kind"] != "hold":
                continue
            r = row["original"]
            kind,k,v = key = tuple(r[f] for f in ("type","id","version"))
            need(key not in self.hold_ids and row["binding"] is None, "unsealed repeated source hold")
            self.hold_ids.add(key)
            mem,tags = r["members"],r["tags"]
            if kind=="node" and k in nodes:
                self.hold_nodes.add(nodes[k])
            elif kind=="way" and k in ways:
                self.hold_edges.update(ways[k])
            elif kind=="relation" and self._projects_as_veto(tags):
                rs = [(i,t) for i,_,t in mem]
                ids = [n for _,n,_ in mem]
                if (rs==[("way","from"),("node","via"),("way","to")] and ids[1] in nodes
                    and len(ways[ids[0]])==len(ways[ids[2]])==1):
                    self.hold_turns.add((nodes[ids[1]],ways[ids[0]][0],ways[ids[2]][0]))
                elif (3<=len(rs)<=6 and rs==[("way","from")]+[("way","via")]*(len(rs)-2)+[("way","to")]
                      and all(len(ways[i])==1 for i in ids)):
                    patterns.add(tuple(ways[i][0] for i in ids))
                else:
                    self.unknown.add(key)
            else:
                self.unknown.add(key)
        self.patterns = frozenset(patterns)
        self.prefixes = {p[:i] for p in patterns for i in range(1,len(p))}

    @staticmethod
    def _projects_as_veto(tags):
        if tags.get("type")!="restriction":
            return False
        # A known restrictive movement is always conservatively denied in LAB.
        # Do not read "only", exemptions or unknown conditions as permission.
        if set(tags)=={"type","restriction"}:
            return tags["restriction"] in TURNS
        return (set(tags)=={"type","restriction:conditional"} and
                tags["restriction:conditional"].partition(" @ ")[0] in TURNS and
                bool(tags["restriction:conditional"].partition(" @ ")[2]))

    def _open(self,a,hold):
        return not (hold and (self.unknown or a.edge in self.hold_edges or
                    self.nodes[a.head] in self.hold_nodes or self.nodes[a.tail] in self.hold_nodes))

    def _context(self, prev, edge):
        seq = prev+(edge,)
        if any(seq[-n:] in self.patterns for n in range(1,len(seq)+1)):
            return None
        return next((seq[-n:] for n in range(len(seq),0,-1) if seq[-n:] in self.prefixes),())

    def _moves(self,state,s,t,hold):
        if state == START:
            previous, history = None,()
            options = self.on[s["edge"]]
        else:
            vertex,previous,history = state
            options = self.out[vertex]
        for a in options:
            if not self._open(a,hold):
                continue
            if previous is not None:
                move = (self.nodes[a.head],previous,a.edge)
                if previous==a.edge or move in self.hard or (hold and move in self.hold_turns):
                    continue
            nxt = self._context(history,a.edge) if hold else ()
            if nxt is None:
                continue
            lo = s["offset"] if state==START else a.begin
            finish = a.edge==t["edge"] and (state!=START or
                      ((t["offset"]>lo) if a.side==0 else (t["offset"]<lo)))
            if state!=START and not finish and a.edge==s["edge"]:
                continue
            hi = t["offset"] if finish else a.finish
            if not (0<=lo<=a.length and 0<=hi<=a.length and (hi>lo if a.side==0 else hi<lo)):
                continue
            key = (a.edge,a.side,lo,hi)
            yield (STOP if finish else (a.tail,a.edge,nxt)), key, abs(lo-hi)

    def _optimum(self,s,t,hold):
        dist, order, heap, serial = {START:0},[],[(0,0,START)],count(1)
        steps, peak = 0,1
        def measured(state):
            nonlocal steps
            for q in self._moves(state,s,t,hold):
                steps += 1
                if steps>MAX_MOVES:
                    raise Capacity("transition bound")
                yield q
        while heap:
            cost,_,state = heappop(heap)
            if cost != dist[state]:
                continue
            order.append(state)
            if state == STOP:
                break
            for nxt,_,units in measured(state):
                z = cost+units
                if nxt not in dist or z<dist[nxt]:
                    if len(dist)>=MAX_STATES and nxt not in dist or len(heap)>=MAX_HEAP:
                        raise Capacity("search state or queue bound")
                    dist[nxt] = z
                    heappush(heap,(z,next(serial),nxt))
                    peak=max(peak,len(heap))
        work = dict(states_discovered=len(dist), settled=len(order), moves=steps, peak_queue=peak)
        if not order or order[-1]!=STOP:
            return None,work
        # Reverse the positive-weight shortest-path DAG; greedy logical tokens
        # on that DAG reproduce lexicographic route rank without storing path
        # copies (or allowing physical ordinal to serve as a tie-break).
        suffix = {STOP:None}
        for state in reversed(order[:-1]):
            choices = ((token,nxt) for nxt,token,n in measured(state)
                       if nxt in suffix and dist[state]+n==dist[nxt])
            x = min(choices,default=None)
            if x is not None:
                suffix[state]=x
        need(START in suffix,"shortest path predecessor relation lost")
        result, state = [],START
        while state!=STOP:
            token,state=suffix[state]
            result.append(token)
        work["moves"]=steps
        return (dist[STOP],result),work

    def _simple_oracle(self,s,t,hold):
        """Exhaustive small-domain fallback, only needed for cyclic optimal walks."""
        if len(self.nodes)>64 or len(self.arcs)>128:
            return None,None
        todo=[(START,(),frozenset(),0)]
        best,n=None,0
        while todo:
            state,path,seen,cost=todo.pop()
            n+=1
            if n>65_536:
                raise Capacity("bounded small simple-path fallback")
            if best is not None and cost>=best[0]:
                continue
            for nxt,token,v in self._moves(state,s,t,hold):
                rank=(cost+v,path+(token,))
                if nxt==STOP:
                    if best is None or rank<best:
                        best=rank
                elif nxt[0] not in seen:
                    todo.append((nxt,rank[1],seen|{nxt[0]},rank[0]))
        return best,dict(visited_prefixes=n)

    @staticmethod
    def _anchor(q):
        return dict(claim=q["claim"],edge=q["edge"],owner_s5=q["s5_key"],rd=q["rd"],
                    number=q["number"],s8_roadside=q["side"],stored_position=q["offset"],
                    xy=list(q["xy"]))

    def _simple(self, keys):
        visits = [self.arcs[e,d].tail for e,d,_,_ in keys[:-1]]
        return len(visits)==len(set(visits))

    def route(self, source_claim, target_claim):
        need(source_claim in self.anchors and target_claim in self.anchors, "unknown exact S8 claim")
        s,t = self.anchors[source_claim],self.anchors[target_claim]
        output = {**self.identity,"schema":SCHEMA,"release":NO_GO,"scope":SCOPE,
                  "native_RouteCalculation":False,"native_route_finalization":False,
                  "source":self._anchor(s),"target":self._anchor(t),"status":None,"rows":None,
                  "clipped_stored_metric_units":None,"work":{}}
        if self.unknown:
            output["status"]=UNMAPPED
            return output
        same = (s["s5_key"],s["offset"])==(t["s5_key"],t["offset"])
        try:
            if same:
                found = any(self._open(a,True) for a in self.on[s["edge"]])
                output["status"] = SAME if found else (HELD if self.on[s["edge"]] else NO_PATH)
                if found:
                    output["rows"],output["clipped_stored_metric_units"]=[],0
                return output
            best,work = self._optimum(s,t,True)
            output["work"]["strict"]=work
            if best is not None and not self._simple(best[1]):
                best,proof=self._simple_oracle(s,t,True)
                if proof is None:
                    # A shorter state-valid walk can revisit a typed junction.
                    # Never mark the simple domain unreachable or publish that walk.
                    output["status"]=CYCLIC
                    return output
                output["work"]["strict_simple_fallback"]=proof
            if best is None:
                without,relaxed=self._optimum(s,t,False) if self.hold_ids else (None,None)
                if relaxed is not None:
                    output["work"]["diagnostic_relaxed_only"]=relaxed
                if without is not None and not self._simple(without[1]):
                    without,proof=self._simple_oracle(s,t,False)
                    if proof is None:
                        output["status"]=CYCLIC
                        return output
                    output["work"]["diagnostic_relaxed_simple_fallback"]=proof
                output["status"]=NO_PATH if without is None else HELD
            else:
                value, result = best
                output["status"],output["clipped_stored_metric_units"]=FOUND,value
                output["rows"]=[self.arcs[e,d].row(lo,hi) for e,d,lo,hi in result]
                self.check_path(output)
        except Capacity as e:
            output["status"]=LIMIT
            output["work"]["stopped"]=str(e)
        return output

    def check_path(self, result):
        """Audit serialized witness against exact MP0, S8 endpoints and strict transitions."""
        need(all(result[k]==v for k,v in self.identity.items()) and
             result["release"]==NO_GO and result["status"]==FOUND and
             result["native_RouteCalculation"] is False and result["native_route_finalization"] is False and
             result["schema"]==SCHEMA and result["scope"]==SCOPE,
             "foreign edition or nonlaboratory route claim")
        s,t=(self.anchors[result[d]["claim"]] for d in ("source","target"))
        need(result["source"]==self._anchor(s) and result["target"]==self._anchor(t),
             "claimed endpoint differs from exact S8")
        state,seen,strokes,n = START,set(),[],0
        rows=result["rows"]
        need(type(rows) is list and 0<len(rows)<=MAX_RECORDS, "invalid witness count")
        for i,row in enumerate(rows):
            key=tuple(row[k] for k in ("logical_edge","direction_side","first_offset","last_offset"))
            opts=[(nxt,units) for nxt,tok,units in self._moves(state,s,t,True) if key==tok]
            need(len(opts)==1,"forbidden turn, direction, history, or discontinuous typed S4")
            state,units=opts[0]
            a=self.arcs[key[:2]]
            need(wire(row)==wire(a.row(*key[2:])), "physical rows or declared metrics changed")
            need((state==STOP)==(i==len(rows)-1) and (state==STOP or a.tail not in seen),
                 "unterminated or cyclic typed route rows")
            seen.add(a.tail)
            strokes.append((a.xy(key[2]),a.xy(key[3])))
            n+=units
        need(type(result["clipped_stored_metric_units"]) is int and result["clipped_stored_metric_units"]==n and
             strokes[0][0]==tuple(s["xy"]) and strokes[-1][1]==tuple(t["xy"]) and
             all(a[1]==b[0] for a,b in zip(strokes,strokes[1:])),
             "clipped integer metric or exact source/target geometry differs")
        return tuple(strokes)


def report(road, queries=None):
    g = RouteGraph(road)
    if queries is None:
        need(len(g.anchors)**2<=MAX_QUERY,"specify bounded ordered S8 queries")
        queries=product(sorted(g.anchors),repeat=2)
    from itertools import islice
    qs = list(islice(queries,MAX_QUERY+1))
    need(0<len(qs)<=MAX_QUERY,"empty or unbounded route batch")
    qs = [tuple(q) for q in qs]
    need(len(set(qs))==len(qs) and all(len(q)==2 for q in qs),"queries must be unique ordered S8 pairs")
    return dict(schema=SCHEMA,scope=SCOPE,release=NO_GO,**g.identity,
                parcel_count=g.parcels,typed_heads=len(g.nodes),physical_seams=g.seams,
                typed_xy_collisions=g.typed_xy_collisions,directed_edges=len(g.arcs),
                source_holds=sorted(g.hold_ids),unknown_source_holds=sorted(g.unknown),
                witnesses=[g.route(a,b) for a,b in sorted(qs)], gates_promoted=[],media_created=False)


def _picture(graph,result,width,height,quarters):
    need(type(width) is type(height) is type(quarters) is int and 96<=width<=1536 and
         64<=height<=1024 and 0<=quarters<=3, "bounded diagnostic camera")
    strokes = graph.check_path(result)
    geometry = [tuple(t[:2] for t in ends) for _,ends in sorted(graph.geometry.items())]
    def turn(x,y):
        return ((x,y),(-y,x),(-x,-y),(y,-x))[quarters]
    points = [turn(*p) for e in geometry for p in e]
    xs,ys = zip(*points)
    cx,cy = min(xs)+max(xs),min(ys)+max(ys)
    scale=min(Fraction(width-40,max(1,max(xs)-min(xs))),Fraction(height-40,max(1,max(ys)-min(ys))))
    def pixel(p):
        x,y=turn(*p)
        return round((width+scale*(2*x-cx))/2),round((height-scale*(2*y-cy))/2)
    return [tuple(map(pixel,e)) for e in geometry],[tuple(map(pixel,e)) for e in strokes]


def diagram_png(graph,result,*,width=900,height=500,quarters=0):
    """Independent raster of exact MP0/S8 strokes, with a visible LAB stamp; not FEA/Atlas."""
    roads,path = _picture(graph,result,width,height,quarters)
    pix = bytearray(b"\x16\x1b\x24"*(width*height))
    budget = 8_388_608
    def dot(x,y,c):
        if 0<=x<width and 0<=y<height:
            at=3*(y*width+x)
            pix[at:at+3]=c
    def line(a,b,c,bold=False):
        nonlocal budget
        x,y=a
        u,v=b
        dx,dy=abs(u-x),-abs(v-y)
        sx,sy=(1 if u>x else -1),(1 if v>y else -1)
        e=dx+dy
        budget-=1+max(dx,-dy)
        need(budget>=0,"diagnostic stroke operation bound")
        while True:
            dot(x,y,c)
            if bold:
                for i,j in ((0,1),(0,-1),(1,0),(-1,0)):
                    dot(x+i,y+j,c)
            if (x,y)==(u,v):
                break
            p=2*e
            if p>=dy:
                e+=dy
                x+=sx
            if p<=dx:
                e+=dx
                y+=sy
    for a,b in roads:
        line(a,b,b"\x74\x82\x90")
    for a,b in path:
        line(a,b,b"\x29\xd7\xff",True)
    for (x,y),col in ((path[0][0],b"\x86\xf8\x77"),(path[-1][1],b"\xf9\xba\x61")):
        for dx in range(-3,4):
            for dy in range(-3,4):
                if dx*dx+dy*dy<=10:
                    dot(x+dx,y+dy,col)
    for j,pattern in enumerate(("100100100100111","010101111101101","110101110101110")):
        for i,x in enumerate(pattern):
            if x=="1":
                for a in (0,1):
                    for b in (0,1):
                        dot(6+j*8+i%3*2+a,6+i//3*2+b,b"\xff\x9d\x73")
    raw=b"".join(b"\0"+pix[3*y*width:3*(y+1)*width] for y in range(height))
    def chunk(k,data):
        return pack(">I",len(data))+k+data+pack(">I",zlib.crc32(k+data))
    return (b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",pack(">IIBBBBB",width,height,8,2,0,0,0))+
            chunk(b"tEXt",b"Scope\x00LAB NON-DRIVABLE; not OEM Atlas")+
            chunk(b"IDAT",zlib.compress(raw,9))+chunk(b"IEND",b""))


def diagram_svg(graph,result,*,width=900,height=500,quarters=0):
    roads,path = _picture(graph,result,width,height,quarters)
    def poly(lines,c,w):
        return '<path fill="none" stroke="'+c+'" stroke-width="'+str(w)+'" d="'+''.join(
            f'M{x} {y}L{u} {v}' for (x,y),(u,v) in lines)+'"/>'
    points=''.join(f'<circle cx="{p[0]}" cy="{p[1]}" r="4" fill="{c}"/>'
                   for p,c in ((path[0][0],"#86f877"),(path[-1][1],"#f9ba61")))
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}">'
            '<title>LAB NON-DRIVABLE; not OEM Atlas</title><rect width="100%" height="100%" fill="#161b24"/>'
            +poly(roads,"#748290",1)+poly(path,"#29d7ff",3)+points+
            '<text x="8" y="15" fill="#ff9d73" font-size="10">LAB NON-DRIVABLE</text></svg>').encode("ascii")
