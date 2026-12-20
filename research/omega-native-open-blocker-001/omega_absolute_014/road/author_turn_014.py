#!/usr/bin/env python3
"""Compile fenced fictional pair exclusions into a decoded parcel, not a map."""
from argparse import ArgumentParser
from collections import Counter, defaultdict
from dataclasses import dataclass
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import math
from pathlib import Path
import re
import struct
import subprocess
import sys
from types import SimpleNamespace

BASE = "288cf80cd6c202a3af82839ab9ba3f97dd750842"
TREE = Path("research/omega-native-open-blocker-001")
FIXTURE = "AUTHOR-TURN-FIXTURE-014.json"
FIXTURE_SHA = "29a792a88cd16eb98c7153f08bbbefabb24a2e0ff2505bbd79ff3d1a5b882937"
SYNTHETIC = "FICTIONAL COMPONENT ONLY; NOT A ROAD PRODUCT"
SCOPE = "UNCONDITIONAL_CAR_LOCAL_COMPONENT"
HOLD = "BLOCKER 001 / NO_GO"
PINS = {
    "omega_absolute_012/road/typed_incidence_012.py":
        "fd4924f627662b22f6a807fad341ed7d2e749c8a4de008ff5ee3d809c3e84de2",
    "omega_absolute_013/road/turn_delta_013.py":
        "4b0c7ffc6a74adf576f1860740a1b6aebaccacb44472b5f8f63721aa0ecd1f5e",
    "omega_absolute_011/navigation/native_successor_011.py":
        "fe00cc4f6e24145e2cd8e06b4e52d6e214d1ced7a72f130e253aa7da249f1cdb",
}
EXPECTED_PAIRS = {
    ("LOW", "W", "N"): ("K1",),
    ("LOW", "E", "N"): ("K2",),
    ("LOW", "E", "R"): ("K2",),
}
PARCEL = 1
NATIVE_MODE = 1
CLASSES = {(4, 0), (5, 3), (7, 1), (10, 0)}
ROW = struct.Struct("<HHBBHHI")


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return sha256(raw).hexdigest()


def wire_json(value):
    return (json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n").encode()


def plain_keys(row, keys, reason):
    need(type(row) is dict and set(row) == set(keys.split()), reason)


def token(name):
    return type(name) is str and re.fullmatch("[A-Z][A-Z_0-9]{0,23}", name) is not None


def load_fixture():
    raw = Path(__file__).with_name(FIXTURE).read_bytes()
    need(sha(raw) == FIXTURE_SHA, "unexpected fictional fixture identity")
    return json.loads(raw)


def exact_helper(repo, tail, name):
    path = repo / TREE / tail
    raw = path.read_bytes()
    need(sha(raw) == PINS[tail], "immutable dependency differs: " + tail)
    spec = spec_from_file_location(name, path)
    mod = module_from_spec(spec)
    sys.modules[name] = mod
    exec(compile(raw, str(path), "exec"), vars(mod))
    return mod


def metric(a, b):
    """Use the established straight fixture metric, with ties out of scope."""
    rad = math.pi / 18_000_000
    dx = abs(a[0] - b[0]) * 6378137 * math.cos(((a[1] + b[1]) // 2) * rad)
    dy = abs(a[1] - b[1]) * 6356752.3
    exact = math.hypot(dx, dy) * rad * 3937 / 1200
    whole = math.floor(exact + 0.5)
    need(0 < whole < 65536 and abs(exact - math.floor(exact) - 0.5) > 1e-9,
         "degenerate or out-of-scope metric")
    return whole


@dataclass(frozen=True)
class Graph:
    coords: dict
    edges: dict  # physical storage order and fixed authored class, not a roads-to-class mapping
    orders: dict  # two physical orderings: head -> ordered (edge, side)
    pairs: dict  # (head, approach, exit) -> list of authored relation identities
    only: dict

    def physical_rows(self, order):
        return tuple(h for name, rr in self.orders[order].items()
                     for h in ((name, None) if len(rr)>4 else (name,)))

    def physical_points(self, order):
        # A continuation row has a numeric S0 position but is never an
        # addressable head nor used as a routing endpoint.
        head = None
        for name in self.physical_rows(order):
            if name is not None:
                head = name
            x, y, z = self.coords[head]
            yield x, y, z if name is not None else 0


def compile_graph(obj):
    """Intentionally supports only small independently annotated fictional fixtures."""
    plain_keys(obj, "scope nodes edges layout_b relations", "not a supported fictional graph schema")
    need(obj["scope"] == SYNTHETIC, "real graphs are out of scope")
    nodes, edges = {}, {}
    need(type(obj["nodes"]) is list and 2 <= len(obj["nodes"]) <= 64,
         "bounded node registry required")
    for row in obj["nodes"]:
        need(type(row) is list and len(row) == 4, "wrong node schema")
        name, x, y, z = row
        need(token(name) and name not in nodes and type(x) is type(y) is type(z) is int
             and abs(x) < 18_000_000 and abs(y) < 9_000_000 and -128 <= z < 128,
             "duplicate or untyped node")
        nodes[name] = x, y, z
    need(len(set(nodes.values())) == len(nodes), "ambiguous complete coordinate tuple")
    orig = defaultdict(list)
    need(type(obj["edges"]) is list and 1 <= len(obj["edges"]) <= 192,
         "bounded edge registry required")
    for row in obj["edges"]:
        need(type(row) is list and len(row) == 5, "wrong edge schema")
        name, a, b, c, subgroup = row
        need(all(token(t) for t in (name, a, b)) and name not in edges
             and a in nodes and b in nodes and a != b and nodes[a][:2] != nodes[b][:2]
             and type(c) is type(subgroup) is int and (c, subgroup) in CLASSES,
             "untyped edge or unsupported fixture class")
        edges[name] = a, b, c, subgroup, metric(nodes[a], nodes[b])
        orig[a].append((name, 0))
        orig[b].append((name, 1))
    need(set(orig) == set(nodes) and all(1 <= len(v) <= 8 for v in orig.values()),
         "fixture requires every node incident and bounded S4 heads")
    a = {h: tuple(orig[h]) for h in nodes}
    b = dict(a)
    need(type(obj["layout_b"]) is dict and set(obj["layout_b"]) <= set(a),
         "unknown physical head in ordering")
    for h, ordered in obj["layout_b"].items():
        by_edge = dict(a[h])
        need(type(ordered) is list and all(token(e) for e in ordered)
             and len(ordered) == len(by_edge) and set(ordered) == set(by_edge),
             "layout loses, aliases or adds a physical role")
        b[h] = tuple((e, by_edge[e]) for e in ordered)
    explicit, only, seen = defaultdict(set), {}, set()
    need(type(obj["relations"]) is list and len(obj["relations"]) <= 256,
         "bounded relation registry required")
    for r in obj["relations"]:
        plain_keys(r, "id kind scope head incoming outgoing", "unsupported relation members")
        rid, kind, scope, h = (r[i] for i in ("id", "kind", "scope", "head"))
        need(token(rid) and rid not in seen, "missing or duplicate relation identity")
        seen.add(rid)
        need(kind in ("no_turn", "only_turn") and scope == SCOPE,
             "unsupported relation history, direction or conditional scope")
        need(token(h) and h in a, "unknown physical head")
        roles = (r["incoming"], r["outgoing"])
        need(all(type(e) is list and len(e) == 2 and token(e[0]) and type(e[1]) is int
                 and tuple(e) in a[h] for e in roles),
             "role is not incident at the declared head and side")
        (prev, _), (next_, _) = roles
        need(prev != next_, "self direction is not an authored relation")
        if kind == "no_turn":
            explicit[h, prev, next_].add(rid)
            continue
        key = (h, prev)
        need(key not in only or only[key] == next_, "conflicting only-turn witnesses")
        only[key] = next_
        for e, _ in a[h]:
            if e not in (prev, next_):
                explicit[h, prev, e].add(rid)
    need(all((h, prev, keep) not in explicit for (h, prev), keep in only.items()),
         "selected only-turn exit simultaneously excluded")
    return Graph(nodes, edges, {"A": a, "B": b},
                 {pair: tuple(sorted(ids)) for pair, ids in sorted(explicit.items())}, only)


def body_baseline(graph, ordering):
    """Decoded numerical fixture; no MP0 header, container or opening metadata."""
    arms = graph.orders[ordering]
    physical = graph.physical_rows(ordering)
    ni = {n:k for k,n in enumerate(physical) if n is not None}
    ei = {e: k for k, e in enumerate(graph.edges)}
    slots = {(h, e, s): i for h, rr in arms.items() for i, (e, s) in enumerate(rr)}
    s0 = b"".join(struct.pack("<Hii",0,x,y) for x,y,_ in graph.physical_points(ordering))
    s1 = b"".join(struct.pack("<Hb", ni[h], z) for h, (_, _, z) in graph.coords.items() if z)
    s4 = bytearray()
    for rr in arms.values():
        degree = len(rr)
        sides = sum(s << i for i, (_,s) in enumerate(rr))
        ords = [ei[e] for e,_ in rr]
        if degree <= 4:
            s4 += struct.pack("<BB4H",degree | sides<<4,0,*(ords+[0]*(4-degree)))
        else:
            s4 += struct.pack("<BBH8H",degree,sides,0,*(ords+[0]*(8-degree)))
    # Both markers plus an explicit self exclusion here describe what happens
    # inside this synthetic gate control; they are NOT native traffic permission.
    s5 = b"".join(ROW.pack(0x300 | c << 3 | r, 0,
                            1 << slots[a, e, 0], 1 << slots[b, e, 1],
                            ni[a], ni[b], length)
                  for e, (a, b, c, r, length) in graph.edges.items())
    sections = (s0, s1, b"", b"", s4, s5, b"", b"", b"", b"", b"")
    counts = (len(physical),len(s1)//3,0,0,len(physical),len(ei),0,0,0,0,0)
    result = bytearray()
    at = 46
    for payload, count in zip(sections, counts, strict=True):
        result += struct.pack("<HH", at, count)
        at += len(payload)
    return bytes(result) + b"\0\0" + b"".join(sections)


@dataclass(frozen=True)
class ExclusionPlan:
    scope_order: str
    baseline_sha256: str
    changes: tuple


def bind_plan(graph, ordering, baseline):
    """Bind the logical exclusions to exact physical slots of a single revision."""
    need(ordering in graph.orders and baseline == body_baseline(graph, ordering),
         "baseline differs from fictional source and ordering")
    heads = graph.orders[ordering]
    ei = {e: i for i, e in enumerate(graph.edges)}
    s5 = int.from_bytes(baseline[20:22], "little")
    bits = defaultdict(int)
    for h, a, b in graph.pairs:
        indexes = {e: (i, s) for i, (e, s) in enumerate(heads[h])}
        s = indexes[b][1]
        bits[s5 + ROW.size*ei[b] + 4 + s] |= 1 << indexes[a][0]
    edits = tuple((at, baseline[at], baseline[at] | mask) for at, mask in sorted(bits.items()))
    need(all(old != new for _, old, new in edits), "fictional obligations created no new exclusions")
    return ExclusionPlan(ordering, sha(baseline), edits)


def edit(graph, ordering, baseline, plan):
    need(plan.baseline_sha256 == sha(baseline) and plan.scope_order == ordering,
         "stale ordering or baseline SHA for physical edits")
    need(plan == bind_plan(graph, ordering, baseline), "non-authorized synthetic mask edits")
    out = bytearray(baseline)
    for at, old, new in plan.changes:
        need(out[at] == old and new | old == new, "non-monotone local edit")
        out[at] = new
    return bytes(out)


def u16(data, offset):
    return int.from_bytes(data[offset:offset+2], "little")


def readback(graph, ordering, raw, baseline, expected_nonself):
    """Read physically stored lengths and pair matrices without using the compile plan."""
    need(len(raw) == len(baseline) and raw[:46] == baseline[:46],
         "physical header or extent changed")
    offsets = [u16(raw, 4*i) for i in range(11)]
    counts = [u16(raw, 4*i+2) for i in range(11)]
    names, enames = graph.physical_rows(ordering),tuple(graph.edges)
    need(counts[4] == counts[0] == len(names) and counts[5] == len(enames)
         and offsets[5] - offsets[4] == 10*len(names)
         and offsets[6] - offsets[5] == 14*len(enames), "invalid decoded wire extent")
    points = [struct.unpack_from("<Hii", raw, offsets[0]+10*i) for i in range(counts[0])]
    tags = dict(struct.iter_unpack("<Hb", raw[offsets[1]:offsets[2]]))
    need(len(tags) == counts[1] and all(0 <= i < len(names) for i in tags), "bad signed tag table")
    for i,want in enumerate(graph.physical_points(ordering)):
        need(points[i][0] == 0 and (*points[i][1:], tags.get(i, 0)) == want,
             "physical coordinate or signed tag changed")
    can_change = {offsets[5]+14*i+j for i in range(len(enames)) for j in (4,5)}
    need(all(old == new or i in can_change and old | new == new
             for i, (old, new) in enumerate(zip(baseline, raw, strict=True))),
         "changed geometry, direction marker, length or non-monotone bit")
    landed, diagonal, total = set(), set(), set()
    k=0
    while k < len(names):
        h=names[k]
        at=offsets[4]+10*k
        degree=raw[at] & 15
        wide=degree>4
        need(h is not None and 1<=degree<=8 and
             (not wide or k+1<len(names) and names[k+1] is None),
             "S4 continuation is not a physical head")
        first=at+(4 if wide else 2)
        sides=raw[at+1] if wide else raw[at]>>4
        rows=tuple((u16(raw,first+2*j),(sides>>j)&1) for j in range(degree))
        need(all(i < len(enames) for i,_ in rows),"invalid S4 ordinal")
        named = tuple((enames[e], s) for e, s in rows)
        need(named == graph.orders[ordering][h], "unexpected S4 physical ordering")
        for j, (edge, side) in enumerate(rows):
            addr = offsets[5]+14*edge
            # Structural and numeric inputs are checked against source rows,
            # not the intended result of any bit-offset plan.
            flags, low, high = (u16(raw, addr+i) for i in (0,6,8))
            a,b,c,r,length=graph.edges[enames[edge]]
            need(names[low] == a and names[high] == b and
                 (low,high)[side] == k and flags == 0x300 | c<<3 | r and
                 int.from_bytes(raw[addr+10:addr+14],"little")==length,
                 "stored flags or typed geometry differs")
            mask = raw[addr+4+side]
            need(mask >> degree == 0, "local mask contains out-of-scope slot")
            for i, (prev, _) in enumerate(rows):
                if mask & 1 << i:
                    result = h, enames[prev], enames[edge]
                    total.add(result)
                    (diagonal if i == j else landed).add(result)
        k+=1+int(wide)
    want_self = {(h,e,e) for h, rr in graph.orders[ordering].items() for e,_ in rr}
    need(diagonal == want_self and landed == set(expected_nonself),
         "physical mask represents a different named exclusion set")
    return total


def via_history_control(graph):
    """A local ordered pair cannot distinguish these different P/Q histories."""
    def drive(path):
        current = "FEED_P" if path[0] == "P" else "FEED_Q"
        arrived = []
        for e in path:
            a,b,*_ = graph.edges[e]
            need(current in (a,b), "broken fiction control path")
            current = b if a == current else a
            arrived.append(current)
        return tuple(arrived)
    blocked_path = ("P","W","E")
    control_path = ("Q","W","E")
    need(drive(blocked_path)==drive(control_path)==("WEST","LOW","EAST") and
         blocked_path[-2:]==control_path[-2:] and blocked_path!=control_path,
         "lossy projection witness changed")
    return {"scoped_via_history":list(blocked_path),"same_local_pair_different_history":list(control_path),
            "no_local_pair_edit_emitted":True,"typed_pair":["LOW","W","E"]}


def check_rejected(probe, reason):
    try:
        probe()
    except ValueError as e:
        need(str(e) == reason, "negative hit an unintended boundary: " + str(e))
        return str(e)
    raise ValueError("negative was accepted: " + reason)


def helper_runtime(turn, succ, repo, modules):
    # Like the previously pinned numeric laboratory, no W32A object, live map
    # provider, fake service statuses, or patched exe are presented.
    j,n,h,_,_ = turn.turn_runtime(repo, modules)
    rt = SimpleNamespace(j=j,n=n,h=h,turn=turn,speeds=[],ptr=[],norms={},outputs={})
    for mode in range(4):
        p = n.abi
        _, vm, _ = n.leaf(b"",p.SPEED_INIT,{"r4":mode},0,allowed=p.DIV_LEAVES,budget=15000)
        ptr = vm.read(succ.SPEED_POINTER,4)
        address = int.from_bytes(ptr,"little")
        need(address == p.BASESPEED+64*mode,"wrong immutable numeric speed table")
        rt.speeds.append(struct.unpack("<16i",vm.read(address,64)))
        rt.ptr.append(ptr)
    rt.fetch = lambda pg, head, speed: succ.Runtime.fetch(rt, pg, head, speed)
    return rt


def native_case(graph,ordering,raw,expected,rt,succ,delta,typ,*,test_cost=False,same_xy=True):
    independent = typ.parse_page(raw)
    need(not independent.issues and not independent.blocked and sum(independent.good)==2*len(graph.edges),
         "pinned typed parser disagrees with authored local incidences")
    rt.norms.clear()
    rt.outputs.clear()
    s4, rows = rt.j.wire_rows(raw)
    heads = dict(rt.j.heads(s4, rows))
    names,edges=graph.physical_rows(ordering),tuple(graph.edges)
    from_wire={names[i]:tuple((edges[e],s) for e,s in roles) for i,roles in heads.items()}
    need(from_wire == graph.orders[ordering], "second physical layout reader disagrees")
    local=tuple((x,y,z & 0xffff) for x,y,z in graph.physical_points(ordering))
    pg = succ.Page(PARCEL,raw,heads,rows,local,())
    try:
        f,r,stats = set(),set(),Counter()
        for i in sorted(heads):
            h=names[i]
            result=delta.run_junction(rt,succ,pg,i)
            slots=from_wire[h]
            for label, out in (("forward",f),("reverse",r)):
                for k,mask in enumerate(result[label]):
                    for j,(e,_) in enumerate(slots):
                        if mask & 1<<j:
                            out.add((h,slots[k][0],e))
            for k,v in result.items():
                if k.startswith("stock_") or k=="exclusion_gate_tests":
                    stats[k]+=v
            need(result["degree"]==len(slots),"stock head degree changed")
        need(f==expected and r=={(h,b,a) for h,a,b in expected},
             "native typed dispatcher differs from independent named oracle")
        alias={}
        if same_xy:
            high = names.index("UPPER")
            low = names.index("LOW")
            need(local[high][:2]==local[low][:2] and local[high][2]!=local[low][2] and
                 not set(e for e,_ in heads[high]) & set(e for e,_ in heads[low]),
                 "layered heads were spuriously joined")
            # On LOW, the far endpoints of N and R share XY. Independent packed
            # signed S1 roles and real native outputs must choose distinct anchors.
            for e,z in (("N",-3),("R",-2)):
                far = graph.edges[e][0] if e=="N" else graph.edges[e][1]
                j=names.index(far)
                edge=edges.index(e)
                idx=pg.slot(j,edge)
                side=heads[j][idx][1]
                start=52*idx+28+12*side
                previous=rt.fetch(pg,j,NATIVE_MODE)[0][start:start+12]
                chosen, _, _ = succ.find_anchor(rt,pg,low,NATIVE_MODE,previous)
                coords=succ.typed(previous)
                need(from_wire["LOW"][chosen][0]==e and coords[2]==(z & 0xffff),
                     "same XY predecessor collapsed across distinct signed S1 roles")
                alias[e] = list(coords)
            need(alias["N"][:2]==alias["R"][:2] and alias["N"][2]!=alias["R"][2],
                 "same-XY tag control ceased to isolate the third word")
        costs={}
        if test_cost:
            low=names.index("LOW")
            for m in range(4):
                projected=rt.fetch(pg,low,m)[0]
                costs[m]={e:u16(projected,52*j+12) for j,(e,_) in enumerate(from_wire["LOW"])}
        return {"stats":dict(sorted(stats.items())),"forward_excluded":[list(p) for p in sorted(f)],
                "reverse_excluded":[list(p) for p in sorted(r)],"same_XY_native_anchors":alias,
                "numeric_cost_control_by_mode":costs}
    finally:
        rt.norms.clear()
        rt.outputs.clear()


def run(repo, modules, *, private_output=None):
    need(subprocess.check_output(["git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"],
                                 text=True,timeout=30).strip()== BASE,"expected exact OMEGA 013 checkout")
    obj=load_fixture()
    graph=compile_graph(obj)
    need(graph.pairs==EXPECTED_PAIRS,"authored relations differ from independent expected control")
    helper=lambda tail,name:exact_helper(repo,tail,name)
    typ=helper("omega_absolute_012/road/typed_incidence_012.py","omega014_road_typ")
    succ=helper("omega_absolute_011/navigation/native_successor_011.py","omega014_road_succ")
    delta=helper("omega_absolute_013/road/turn_delta_013.py","omega014_road_delta")
    turn=succ.load_turn(repo)
    rt=helper_runtime(turn,succ,repo,modules)
    base, pages, plans, cases = {},{},{},{}
    init = body_baseline(graph,"A")
    test_cost=True
    base_a=readback(graph,"A",init,init,())
    base_native=native_case(graph,"A",init,base_a,rt,succ,delta,typ,test_cost=test_cost)
    for order in ("A","B"):
        base[order]=body_baseline(graph,order)
        plans[order]=bind_plan(graph,order,base[order])
        preferred=edit(graph,order,base[order],plans[order])
        pages[order]=preferred
        expected=readback(graph,order,preferred,base[order],EXPECTED_PAIRS)
        cases[order]=native_case(graph,order,preferred,expected,rt,succ,delta,typ,test_cost=test_cost)
        need(cases[order]["numeric_cost_control_by_mode"] == base_native["numeric_cost_control_by_mode"],
             "scope leaked into stock numeric cost")
    row_a=plans["A"].changes
    row_b=plans["B"].changes
    need(cases["A"]["forward_excluded"]==cases["B"]["forward_excluded"] and
         cases["A"]["reverse_excluded"]==cases["B"]["reverse_excluded"] and
         row_a!=row_b,"slot reorder did not distinguish semantic from physical bytes")
    ni,ei={h:i for i,h in enumerate(graph.coords)},{e:i for i,e in enumerate(graph.edges)}
    def relations():
        return [{"head":h,"incoming":a,"outgoing":b,"relations":list(ids)} for (h,a,b),ids in graph.pairs.items()]
    binding = {"schema":"omega014-fictional-typed-exclusion-v1","NO_GO":True,"fixture_sha256":FIXTURE_SHA,
               "layouts":{order:{"page_sha256":sha(pages[order]),"reference_page_sha256":sha(base[order]),
                                 "head_ordinals":ni,"edge_ordinals":ei,"added_exclusions":relations()}
                          for order in ("A","B")}}
    stale=bytearray(base["B"])
    for i,old,new in row_a:
        stale[i] |= new ^ old  # Use stale slot bits only, deliberately omit A's self-bit positions.
    negatives={
        "stale_A_plan_to_B":check_rejected(lambda:edit(graph,"B",base["B"],plans["A"]),
                                         "stale ordering or baseline SHA for physical edits"),
        "naked_A_bits_to_B":check_rejected(lambda:readback(graph,"B",bytes(stale),base["B"],EXPECTED_PAIRS),
                                         "physical mask represents a different named exclusion set"),
    }
    history=via_history_control(graph)
    if private_output is not None:
        materialize(private_output,pages,binding)
    return {"schema":"omega014-author-turn-receipt-v1","base_git":BASE,"fixture_sha256":FIXTURE_SHA,
            "scope":SYNTHETIC,"status":HOLD,"immutable_native_module_pins":rt.n.stock_fingerprints,
            "ordered_bits_by_revision":{"A":row_a,"B":row_b},"private_binding":binding,
            "baseline":base_native,"native":cases,"negative":negatives,"via_history":history,
            "live_route_or_permissions_proven":False,"H26_or_original_used":False,"iso_written":False}


def materialize(path,pages,binding):
    names={f"SYNTHETIC-TURN-{order}.NON_DRIVABLE.page":b for order,b in pages.items()}
    names["binding.json"]=wire_json(binding)
    path.mkdir(mode=0o700,exist_ok=False)
    try:
        for name, data in names.items():  # terminal binding.json publishes the complete private set
            with (path/name).open("xb") as f:
                f.write(data)
    except (ValueError,OSError):
        for name in names:
            (path/name).unlink(missing_ok=True)
        path.rmdir()
        raise


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True)
    p.add_argument("--modules",type=Path,required=True)
    p.add_argument("--private-output",type=Path)
    a=p.parse_args()
    try:
        value=run(a.repo.resolve(),a.modules.resolve(),private_output=a.private_output)
    except (ValueError,OSError) as e:
        p.exit(2,f"author_turn_014: {e}\n")
    sys.stdout.buffer.write(wire_json(value))


if __name__=="__main__":
    main()
