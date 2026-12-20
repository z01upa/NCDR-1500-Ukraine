#!/usr/bin/env python3
"""Compile typed turn/marker rules across a bounded fictional multi-parcel transaction."""
from argparse import ArgumentParser
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
import json
import math
import re
import struct
import subprocess
import sys

import road_readback_016 as rb

BASE = "1d0c3bd4f7d58ca0e9b35afd0eaf8d378a296880"
SCOPE = "FICTIONAL DECODED ROAD TRANSACTION; NON_DRIVABLE"
HOLD = "BLOCKER 001 / NO_GO"
FIXTURE = Path(__file__).with_name("ROAD-FIXTURE-016.json")
FIXTURE_PIN = "42d1fc049e4ad34128b382ed6d0a6a629bf3ca0068f6c69e09037a4eed329fec"
CLASSES = {(4,0), (5,3), (7,1), (10,0)}
NO = {"no_left_turn","no_right_turn","no_straight_on"}
ONLY = {"only_left_turn","only_right_turn","only_straight_on"}
need = rb.require


def integer(v, lo, hi):
    return type(v) is int and lo <= v <= hi


def token(v):
    return type(v) is str and re.fullmatch("[A-Z][A-Z_0-9]{0,23}",v) is not None


def shape(v, le):
    return type(v) is list and len(v) == le


def keys(v, *s):
    return type(v) is dict and set(v)==set(s)


@dataclass(frozen=True)
class Graph:
    source: dict
    nodes: dict
    edges: dict
    lengths: dict
    arms: dict
    pair: dict
    markers: dict
    ledger: list
    semantic_sha256: str


def metric(a,b):
    rad = math.pi/18_000_000
    h = abs(b[0]-a[0])*6378137*math.cos(((a[1]+b[1])//2)*rad)
    v = abs(b[1]-a[1])*6356752.3
    d = math.hypot(h,v)*rad*3937/1200
    n = math.floor(d+0.5)
    need(0<n<65536 and abs(d%1-0.5)>1e-9,"unsupported metric range or tie")
    return n


def original(record):
    need(keys(record,"kind","binding","original"),"invalid source record shape")
    o = record["original"]
    need(keys(o,"type","id","version","tags","members") and
         o["type"] in ("node","way","relation") and integer(o["id"],1,1<<62) and
         integer(o["version"],1,1<<30),"source identity is incomplete")
    need(type(o["tags"]) is dict and 1<=len(o["tags"])<=32 and
         all(type(k) is type(v) is str and 1<=len(k)<=96 and len(v)<=400 for k,v in o["tags"].items()),
         "invalid raw tag collection")
    need(type(o["members"]) is list and len(o["members"])<=16 and all(
        shape(m,3) and m[0] in ("node","way","relation") and integer(m[1],1,1<<62)
        and type(m[2]) is str and len(m[2])<=64 for m in o["members"]), "invalid ordered source members")
    need(o["type"]=="relation" or not o["members"],"nonrelation cannot contain members")
    return (o["type"],o["id"],o["version"]),o


def unresolved_reason(o):
    t=o["tags"]
    if any(m[0]=="way" and m[2]=="via" for m in o["members"]):
        return "via-way-history-not-local"
    if "barrier" in t:
        return "barrier-policy-unconfirmed"
    if "access" in t or any(k.startswith("motor_vehicle:") for k in t):
        return "access-policy-unconfirmed"
    if any("conditional" in k or k=="except" for k in t):
        return "scope-conditional-or-exempt"
    return "source-semantics-unresolved"


def graph(o):
    need(keys(o,"scope","nodes","edges","parcels","layouts","records") and o["scope"]==SCOPE,
         "only the fenced fictional schema is supported")
    parcels=o["parcels"]
    need(type(parcels) is dict and 2<=len(parcels)<=16 and
         all(token(p) and integer(i,1,8191) for p,i in parcels.items()) and
         len(set(parcels.values()))==len(parcels), "invalid or duplicate parcel keys")
    nodes, edges, lengths, arms = {},{}, {},defaultdict(list)
    need(type(o["nodes"]) is list and 2<=len(o["nodes"])<=96,"bounded node registry required")
    for row in o["nodes"]:
        need(shape(row,7),"invalid node row")
        name,p,x,y,z,id_,v = row
        need(token(name) and name not in nodes and token(p) and p in parcels and
             integer(x,-17_999_999,17_999_999) and integer(y,-8_999_999,8_999_999) and
             integer(z,-128,127) and integer(id_,1,1<<62) and integer(v,1,1<<30),
             "invalid typed source node")
        nodes[name]=tuple(row)
    need(len({n[2:5] for n in nodes.values()})==len(nodes) and
         len({n[5] for n in nodes.values()})==len(nodes) and {n[1] for n in nodes.values()}==set(parcels),
         "duplicate typed head, source node or empty parcel")
    need(type(o["edges"]) is list and 1<=len(o["edges"])<=256,"bounded edge registry required")
    for row in o["edges"]:
        need(shape(row,8),"invalid source edge row")
        name,a,b,c,r,id_,v,occ = row
        need(all(token(x) for x in (name,a,b)) and name not in edges and a in nodes and b in nodes
             and nodes[a][2:4]!=nodes[b][2:4] and type(c) is type(r) is int and (c,r) in CLASSES
             and integer(id_,1,1<<62) and integer(v,1,1<<30) and integer(occ,0,1<<30),
             "untyped or unsupported fictional edge")
        lengths[name] = metric(nodes[a][2:5],nodes[b][2:5])
        edges[name]=tuple(row)
        arms[a].append((name,0))
        arms[b].append((name,1))
    need(len({e[5:8] for e in edges.values()})==len(edges) and
         len({e[1:5] for e in edges.values()})==len(edges) and
         set(arms)==set(nodes) and all(1<=len(v)<=8 for v in arms.values()),
         "duplicate occurrence/physical edge, unowned or >8 arm head")
    for ident in {e[5] for e in edges.values()}:
        need(len({e[6] for e in edges.values() if e[5]==ident})==1,"mixed way revisions")
    need(type(o["layouts"]) is dict and 1<=len(o["layouts"])<=4,"bounded layout set required")
    belongs={p:{e[0] for e in edges.values() if p in {nodes[a][1] for a in e[1:3]}} for p in parcels}
    def permutation(seq, wanted):
        return type(seq) is list and all(token(x) for x in seq) and len(seq)==len(wanted) and set(seq)==wanted
    for name,L in o["layouts"].items():
        need(token(name) and keys(L,"edge_order","arm_order") and
             type(L["edge_order"]) is type(L["arm_order"]) is dict and
             set(L["edge_order"]) == set(parcels) and set(L["arm_order"]) == set(nodes) and
             all(permutation(v,belongs[p]) for p,v in L["edge_order"].items()) and
             all(permutation(v,{e for e,_ in arms[h]}) for h,v in L["arm_order"].items()),
             "physical order loses/adds an edge or arm")
    pair, marker, keep, ledger, seen = defaultdict(set),defaultdict(set),{},[],set()
    need(type(o["records"]) is list and len(o["records"])<=256,"bounded source record registry required")
    for record in o["records"]:
        identity,raw=original(record)
        k, bind=record["kind"],record["binding"]
        need(identity[:2] not in seen,"duplicate/mixed source record revision")
        seen.add(identity[:2])
        record_id="/".join(map(str,identity))
        if k=="hold":
            need(bind is None,"unsupported source policy must not be projected")
            status=unresolved_reason(raw)
        elif k in ("no_turn","only_turn"):
            tags=raw["tags"]
            need(raw["type"]=="relation" and shape(bind,3) and tags.get("type")=="restriction"
                 and set(tags)=={"type","restriction"} and
                 tags["restriction"] in (NO if k=="no_turn" else ONLY), "not an exact unconditional local turn")
            h, aa, bb = bind
            need(token(h) and h in arms and all(shape(v,2) and token(v[0]) and integer(v[1],0,1)
                 and tuple(v) in arms[h] for v in (aa,bb)) and aa[0]!=bb[0],
                 "turn lacks exact incident typed ends")
            incoming,outgoing = aa[0],bb[0]
            need(raw["members"]==[["way",edges[incoming][5],"from"],["node",nodes[h][5],"via"],
                                  ["way",edges[outgoing][5],"to"]] and
                 all(sum(edges[e][5]==edges[q][5] for e,_ in arms[h])==1 for q in (incoming,outgoing)),
                 "ordered source relation differs or has multiple physical candidates on same way")
            if k=="no_turn":
                pair[h,incoming,outgoing].add(record_id)
            else:
                need(keep.get((h,incoming),outgoing)==outgoing,"conflicting only-turn exits")
                keep[h,incoming]=outgoing
                for candidate,_ in arms[h]:
                    if candidate not in {incoming,outgoing}:
                        pair[h,incoming,candidate].add(record_id)
            status="local-pair-projected"
        elif k=="veto_departure":
            need(shape(bind,2) and token(bind[0]) and bind[0] in edges and integer(bind[1],0,1),
                 "unsupported direction binding")
            e,s=bind
            identity_matches = identity == ("way",edges[e][5],edges[e][6])
            need(identity_matches and raw["tags"] == {"oneway":("-1","yes")[s]}
                 and sum(x[5]==edges[e][5] for x in edges.values())==1,
                 "direction is not pinned to one unambiguous unconditional source-way occurrence")
            marker[e,s].add(record_id)
            status="direction-veto-projected"
        else:
            raise ValueError("unknown policy must be preserved via explicit hold")
        ledger.append({"source":raw,"binding":bind,"status":status,"record_id":record_id})
    need(all((h,i,e) not in pair and (e,dict(arms[h])[e]) not in marker for (h,i),e in keep.items()),
         "only-turn target is vetoed; do not manufacture an alternative")
    return Graph(o,nodes,edges,lengths,dict(arms),{k:sorted(v) for k,v in pair.items()},
                 {k:sorted(v) for k,v in marker.items()},
                 sorted(ledger,key=lambda x:x["record_id"]),rb.semantic_checksum(o))


def page(g, layout, part, variant):
    edge_order = g.source["layouts"][layout]["edge_order"][part]
    arm_order = g.source["layouts"][layout]["arm_order"]
    owners = sorted(n for n,v in g.nodes.items() if v[1]==part)
    foreign = sorted({n for e in edge_order for n in g.edges[e][1:3] if g.nodes[n][1]!=part})
    node_ord, foreign_ord, edge_ord, slot = {},{n:i for i,n in enumerate(foreign)},dict(zip(edge_order,range(len(edge_order)))),{}
    count = 0
    s0,s1,s4 = bytearray(),bytearray(),bytearray()
    for n in owners:
        node_ord[n]=count
        x,y,z=g.nodes[n][2:5]
        s0.extend(struct.pack("<Hii",0,x,y))
        if z:
            s1.extend(struct.pack("<Hb",count,z))
        ordering=arm_order[n]
        sides=dict(g.arms[n])
        for i,e in enumerate(ordering):
            slot[n,e]=i
        directional=sum(sides[e]<<i for i,e in enumerate(ordering))
        ords=[edge_ord[e] for e in ordering]
        degree=len(ords)
        if degree>4:
            s0.extend(struct.pack("<Hii",0,x,y))
            s4.extend(struct.pack("<BBH8H",degree,directional,0,*(ords+[0]*(8-degree))))
        else:
            s4.extend(struct.pack("<BB4H",degree|directional<<4,0,*(ords+[0]*(4-degree))))
        count+=1+int(degree>4)
    s2=b"".join(struct.pack("<Hii",0,*g.nodes[n][2:4]) for n in foreign)
    s3=b"".join(struct.pack("<Hb",i,g.nodes[n][4]) for i,n in enumerate(foreign) if g.nodes[n][4])
    s5=bytearray()
    for e in edge_order:
        _,a,b,c,r,*_=g.edges[e]
        flags=0x300 | c<<3 | r
        masks, indices=[],[]
        for side,n in enumerate((a,b)):
            if variant in ("MARKERS","MIXED") and (e,side) in g.markers:
                flags &= ~(0x100<<(1-side))
            if n in node_ord:
                bits=1<<slot[n,e]
                if variant in ("TURNS","MIXED"):
                    bits|=sum(1<<slot[n,prev] for prev,_ in g.arms[n] if (n,prev,e) in g.pair)
                masks.append(bits)
                indices.append(node_ord[n])
            else:
                flags|=0x1000<<side
                masks.append(255)
                indices.append(foreign_ord[n])
        s5.extend(struct.pack("<HHBBHHI",flags,0,*masks,*indices,g.lengths[e]))
    at=46
    out=bytearray()
    values=(s0,s1,s2,s3,s4,s5,b"",b"",b"",b"",b"")
    for payload,n in zip(values,(count,len(s1)//3,len(foreign),len(s3)//3,count,len(edge_order),0,0,0,0,0),strict=True):
        out.extend(struct.pack("<HH",at,n))
        at+=len(payload)
    need(at<=16_384,"fictional page exceeds wire reader extent")
    return bytes(out)+b"\0\0"+b"".join(values)


def compile_layout(g,layout,variant="MIXED"):
    need(layout in g.source["layouts"] and variant in ("BASE","TURNS","MARKERS","MIXED"),"unknown physical layout or variant")
    pages={p:page(g,layout,p,variant) for p in sorted(g.source["parcels"])}
    decoded=rb.image(pages,g.source,layout)
    _,owners,actual_pairs,actual_markers,*_ = decoded
    want_pairs = set(g.pair) if variant in ("TURNS","MIXED") else set()
    want_markers = {(n,s,p) for n,s in g.markers for name,p in owners if n==name} \
        if variant in ("MARKERS","MIXED") else set()
    need(actual_pairs==want_pairs and actual_markers==want_markers,"wire readback differs from compiled source coverage")
    hashes={p:rb.digest(raw) for p,raw in pages.items()}
    rev=rb.digest(rb.canonical([layout,g.semantic_sha256,hashes]))
    binding={"schema":"omega016-private-typed-bind-v1","layout":layout,
             "semantic_sha256":g.semantic_sha256,"page_sha256":hashes,"revision_sha256":rev,
             "release":HOLD,"variant":variant,"native_provider":False,
             "owners":rb.registry_owners(decoded,g.source),
             "source_coverage":g.ledger}
    rb.exact_binding(pages,binding)
    return pages,binding,decoded


def publish_private(output, variants):
    need(output.name.endswith(".NON_DRIVABLE") and output.parent.is_dir() and not output.is_symlink(),
         "private output must use a fresh .NON_DRIVABLE directory")
    created=False
    try:
        output.mkdir(mode=0o700)
        created=True
        for layout, (pages,binding,_) in variants.items():
            stage=output/layout
            stage.mkdir(mode=0o700)
            for p,b in pages.items():
                with (stage/f"{p}.NON_DRIVABLE.page").open("xb") as f:
                    f.write(b)
            with (stage/"binding.json").open("xb") as f:
                f.write(rb.canonical(binding))
    except OSError:
        if created:
            for stage in output.iterdir():
                for path in stage.iterdir():
                    path.unlink()
                stage.rmdir()
            output.rmdir()
        raise


def load_source(path):
    def unique(pairs):
        out={}
        for k,v in pairs:
            need(k not in out,"duplicate JSON member")
            out[k]=v
        return out
    raw=path.read_bytes()
    need(len(raw)<=400_000,"fictional input extent exceeded")
    if path==FIXTURE:
        need(rb.digest(raw)==FIXTURE_PIN,"pinned fixture differs")
    return json.loads(raw,object_pairs_hook=unique),rb.digest(raw)


def compare_bytes(a,b):
    changes=[]
    start=rb.uint16(a,20)
    need(len(a)==len(b) and a[:start]==b[:start],"direction/turn data changed geometry or section extents")
    for at,(x,y) in enumerate(zip(a,b,strict=True)):
        if x==y:
            continue
        offset=(at-start)%14
        need(offset in (1,4,5) and (x|y==y if offset in (4,5) else
             y|x==x and not (x^y)&~3), "nonmonotone or out-of-scope S5 field change")
        changes.append([at,x,y])
    return changes


def build(g):
    reports,mixed,variants={}, {}, {}
    for layout in sorted(g.source["layouts"]):
        cases={v:compile_layout(g,layout,v) for v in ("BASE","TURNS","MARKERS","MIXED")}
        base=cases["BASE"][0]
        pages,binding,dec=cases["MIXED"]
        page_diffs={p:compare_bytes(base[p],b) for p,b in pages.items()}
        n_turn,n_dir=0,0
        for p, rows in page_diffs.items():
            s5=rb.uint16(pages[p],20)
            n_turn+=sum((x^y).bit_count() for at,x,y in rows if (at-s5)%14 in (4,5))
            n_dir+=sum((x^y).bit_count() for at,x,y in rows if (at-s5)%14==1)
        required_dir=len(dec[3])
        need(n_turn==len(g.pair) and n_dir==required_dir,"byte differences do not match source bits")
        reports[layout]={"revision_sha256":binding["revision_sha256"],"page_sha256":binding["page_sha256"],
                         "binding_sha256":rb.digest(rb.canonical(binding)),
                         "variant_sha256":{v:c[1]["page_sha256"] for v,c in cases.items()},
                         "physical_s5":len(dec[1]),"physical_s4_heads":sum(len(v.heads) for v in dec[0].values()),
                         "s4_continuation_rows":sum(len(v.local)-len(v.heads) for v in dec[0].values()),
                         "unique_reciprocal_pairs":len(dec[-1])//2,
                         "xy_only_alias_counts":sorted(dec[-2]),"turn_mask_bits_added":n_turn,
                         "marker_bits_cleared_in_physical_copies":n_dir, "geometry_and_metrics_unchanged":True}
        mixed[layout],variants[layout]=cases["MIXED"],cases
    return reports,mixed,variants


def main(argv=None):
    p=ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True)
    p.add_argument("--source",type=Path,default=FIXTURE)
    p.add_argument("--modules",type=Path)
    p.add_argument("--output",type=Path)
    p.add_argument("--require-complete",action="store_true")
    args=p.parse_args(argv)
    try:
        got=subprocess.check_output(["git","--no-replace-objects","-C",str(args.repo),"rev-parse","HEAD"],
                                    text=True,timeout=20).strip()
        need(got==BASE,"expected exact OMEGA 015 checkout")
        source,source_hash=load_source(args.source)
        g=graph(source)
        held=[r["record_id"] for r in g.ledger if not r["status"].endswith("-projected")]
        if args.require_complete and held:
            print("held unresolved source records: "+", ".join(held),file=sys.stderr)
            return 3
        reports,mixed,variants=build(g)
        controls={}
        is_fixture=source_hash==FIXTURE_PIN
        if is_fixture:
            from road_controls_016 import offline_controls
            controls=offline_controls(g,mixed)
        native=None
        if args.modules is not None:
            need(is_fixture,"only the reviewed fictional fixture can be passed to stock numeric controls")
            from road_controls_016 import native_controls
            native=native_controls(args.repo,args.modules,g,variants,is_fixture)
        if args.output:
            publish_private(args.output,mixed)
        report={"schema":"omega016-author-road-v1","release":HOLD,"base_commit":BASE,"scope":SCOPE,
                "source_sha256":source_hash,"semantic_sha256":g.semantic_sha256,"layout_reports":reports,
                "covered_source_records":len(g.ledger),"source_coverage":g.ledger,
                "unresolved_source_ids":held,"source_policy_complete":not held,"controls":controls,
                "native":native,"live_provider_or_global_route_proven":False,"full_MP0_or_ISO_created":False,
                "H26_or_original_edited":False,"traffic_permission_proven":False,"new_gates_promoted":[]}
        sys.stdout.buffer.write(rb.canonical(report))
        return 0
    except (OSError,ValueError,KeyError,TypeError,IndexError,struct.error,subprocess.SubprocessError) as e:
        print("refused: "+str(e),file=sys.stderr)
        return 2


if __name__=="__main__":
    sys.exit(main())
