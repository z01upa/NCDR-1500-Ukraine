#!/usr/bin/env python3
"""Independent binary S0--S5/S7/S8 reader for disabled OMEGA017 lab pages."""
from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import json
import math
from pathlib import Path
import re
import struct

BASE = "ee85fdb6b2f02438f717166de725df54c5fe9ee6"
HOLD = "BLOCKER 001 / NO_GO"
GEOMETRY_SCOPE = "FICTIONAL DECODED ROAD TRANSACTION; NON_DRIVABLE"
SOURCE_SCHEMA = "omega017-shared-fictional-source-v1"
BIND_SCHEMA = "omega017-disabled-typed-road-edition-v1"
ROW5, ROW7, ROW8 = struct.Struct("<HHBBHHI"), struct.Struct("<HBI"), struct.Struct("<HBIBBH")
GEOMETRY_FIELDS = frozenset(("scope", "nodes", "edges", "parcels", "layouts", "records"))
ORD = "<H"
OFF = 3


def need(condition, why):
    if not condition:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, indent=2, allow_nan=False)+"\n").encode("ascii")


def bounded(path, maximum):
    need(path.is_file() and not path.is_symlink(), "must be ordinary exact lab input")
    with path.open("rb") as stream:
        b=stream.read(maximum+1)
    need(0<len(b)<=maximum,"private member size")
    return b


def unique_json(data):
    def make(pairs):
        d=dict(pairs)
        need(len(d)==len(pairs),"duplicate JSON key")
        return d
    return json.loads(data, object_pairs_hook=make,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError("unsupported nonfinite JSON")))


def uint(v, bits):
    return type(v) is int and 0<=v<1<<bits


def token(v):
    return type(v) is str and re.fullmatch(r"[A-Z][A-Z_0-9]{0,23}",v) is not None


def num(v,lo,hi):
    return type(v) is int and lo<=v<=hi


def xy(v):
    return type(v) is list and len(v)==2 and all(num(x,-18_000_000,18_000_000) for x in v)


def cross(a,b,p):
    return (b[0]-a[0])*(p[1]-a[1])-(b[1]-a[1])*(p[0]-a[0])


def in_segment(a,b,p):
    return not cross(a,b,p) and all(min(x,y)<=z<=max(x,y) for x,y,z in zip(a,b,p))


def contact(a,b,c,d):
    return (in_segment(a,b,c) or in_segment(a,b,d) or in_segment(c,d,a) or in_segment(c,d,b) or
            cross(a,b,c)*cross(a,b,d)<0 and cross(c,d,a)*cross(c,d,b)<0)


def length(a,b):
    r=math.radians(1/100_000)
    dx=math.cos(((a[1]+b[1])//2)*r)*6378137*(a[0]-b[0])
    dy=6356752.3*(a[1]-b[1])
    return math.floor(r*math.hypot(dx,dy)/0.3048006096012192+0.5)


def geometry_source(source):
    need(type(source) is dict and set(source)==GEOMETRY_FIELDS|{"schema","streets","street_by_edge","address_claims"}
         and source["schema"]==SOURCE_SCHEMA and source["scope"]==GEOMETRY_SCOPE,"unsupported synthetic source domain")
    return {k:source[k] for k in sorted(GEOMETRY_FIELDS)}


def street_domain(source):
    streets,by_edge=source["streets"],source["street_by_edge"]
    need(type(streets) is list and 1<=len(streets)<=128 and type(by_edge) is dict
         and set(by_edge)=={e[0] for e in source["edges"]},"street claim coverage")
    for i,row in enumerate(streets):
        need(type(row) is dict and set(row)=={"rd","street_id","stem","suffix"}
             and type(row["rd"]) is int and row["rd"]==i and token(row["street_id"])
             and type(row["stem"]) is str and re.fullmatch(r"[A-Z0-9 ]{1,36}",row["stem"])
             and row["stem"].strip()==row["stem"] and type(row["suffix"]) is str
             and re.fullmatch(r"[A-Z0-9 ]{0,41}",row["suffix"]) and row["suffix"].strip()==row["suffix"]
             and len(label(row))<=45,"RD/TYP label is not in established lab domain")
    need(len({row["street_id"] for row in streets})==len({label(row) for row in streets})==len(streets)
         and all(num(k,0,len(streets)-1) for k in by_edge.values())
         and set(by_edge.values())==set(range(len(streets))),"duplicate or unbound RD")
    return streets,by_edge


def label(road):
    return road["stem"]+(" "+road["suffix"] if road["suffix"] else "")


def source_indexes(source):
    gs=geometry_source(source)
    pars=gs["parcels"]
    need(type(pars) is dict and 2<=len(pars)<=16 and all(token(k) and num(v,1,8191) for k,v in pars.items())
         and len(set(pars.values()))==len(pars),"source parcel domain")
    need(type(gs["nodes"]) is list and type(gs["edges"]) is list and
         2<=len(gs["nodes"])<=96 and 1<=len(gs["edges"])<=256,"source graph domain")
    nodes,edges,lookup,ownership={},{},{},{}
    for n in gs["nodes"]:
        need(type(n) is list and len(n)==7 and token(n[0]) and n[0] not in nodes and n[1] in pars
             and num(n[2],-17_999_999,17_999_999) and num(n[3],-8_999_999,8_999_999)
             and num(n[4],-128,127) and num(n[5],1,1<<62) and num(n[6],1,1<<30)
             and tuple(n[2:5]) not in lookup,"bad named signed head source")
        nodes[n[0]]=n
        lookup[tuple(n[2:5])]=n
    need(len({n[5] for n in nodes.values()})==len(nodes),"ambiguous source node provenance")
    for e in gs["edges"]:
        need(type(e) is list and len(e)==8 and token(e[0]) and e[0] not in edges and e[1] in nodes and e[2] in nodes
             and nodes[e[1]][2:4]!=nodes[e[2]][2:4] and type(e[3]) is type(e[4]) is int
             and tuple(e[3:5]) in {(4,0),(5,3),(7,1),(10,0)} and num(e[5],1,1<<62)
             and num(e[6],1,1<<30) and num(e[7],0,1<<30) and tuple(e[1:5]) not in ownership,"bad exact source S5 occurrence")
        edges[e[0]]=e
        ownership[tuple(e[1:5])]=e
    need(len({tuple(e[5:]) for e in edges.values()})==len(edges),"ambiguous source way occurrence")
    for ident in {e[5] for e in edges.values()}:
        need(len({e[6] for e in edges.values() if e[5]==ident})==1, "mixed way revisions")
    return gs,nodes,edges,lookup,ownership


def claims(source):
    """Narrow authored proof domain; no inference of identity from nearest XY."""
    gs,nodes,edges,_,_=source_indexes(source)
    roads,assigned=street_domain(source)
    provided=source["address_claims"]
    need(type(provided) is list and len(provided)<=128,"bounded explicit S8 declarations")
    prepared,ids,slots,numbers={},set(),set(),set()
    for c in provided:
        need(type(c) is dict and set(c)=={"claim","edge","side","number","xy","doorway_xy"} and token(c["claim"])
             and c["claim"] not in ids and c["edge"] in edges and num(c["side"],0,1)
             and num(c["number"],1,(1<<18)-1) and xy(c["xy"]) and xy(c["doorway_xy"]),"unproved exact address declaration")
        edge,side,no=c["edge"],c["side"],c["number"]
        rd=assigned[edge]
        n,m=[nodes[x] for x in edges[edge][1:3]]
        a,b=n[2:4],m[2:4]
        door,p=c["doorway_xy"],c["xy"]
        w=length(a,b)
        need(n[1]==m[1] and w>0 and not w%2 and [a[0]+b[0],a[1]+b[1]]==[2*x for x in p] and
             (b[0]-a[0])*(door[0]-p[0])+(b[1]-a[1])*(door[1]-p[1])==0 and
             cross(a,b,door)*(1 if side==0 else -1)>0,"no local exact midpoint / approached storage side")
        need(all(not contact(door,p,nodes[e[1]][2:4],nodes[e[2]][2:4])
                 for e in edges.values() if e[0]!=edge),"competing doorway on another surveyed approach")
        part=n[1]
        key=(edge,side)
        address=(rd,no)
        need(key not in slots and address not in numbers,"repeated singleton side or ambiguous RD/number")
        ids.add(c["claim"])
        slots.add(key)
        numbers.add(address)
        prepared[key]={**c,"part":part,"parcel":gs["parcels"][part],"rd":rd,
            "street_id":roads[rd]["street_id"],"position_class":4,"offset":w//2}
    return prepared


@dataclass(frozen=True)
class Page:
    sections: tuple
    counts: tuple
    local: tuple
    remote: tuple
    heads: dict
    s5: tuple
    s7: dict
    s8: tuple

    def end(self, edge, side):
        row=self.s5[edge]
        far=bool(row[0] & (0x1000<<side))
        idx=row[4+side]
        points=self.remote if far else self.local
        need(idx<len(points), "S5 cites no typed endpoint")
        return far,idx,points[idx]


def read_coords(body,tags,n,m):
    need(len(body)==10*n and len(tags)==3*m,"absolute signed coordinate section count")
    pts=[]
    for span,x,y in struct.iter_unpack("<Hii",body):
        need(not span,"not an absolute synthetic node")
        pts.append((x,y))
    z={}
    for i,s in struct.iter_unpack("<Hb",tags):
        need(i<n and i not in z and s,"zero/duplicate signed tag or missing point")
        z[i]=s
    return tuple((*p,z.get(i,0)) for i,p in enumerate(pts))


def read_page(raw):
    need(type(raw) is bytes and 46<=len(raw)<=16_384,"unrecognized decoded page extent")
    hdr=struct.unpack_from("<23H",raw)
    off=hdr[:22:2]+(len(raw),)
    cnt=hdr[1:22:2]
    need(off[0]==46 and tuple(sorted(off))==off and hdr[-1]==0
         and all(not cnt[k] and off[k]==off[k+1] for k in (6,9,10)),"held-only synthetic directory")
    sections=tuple(raw[a:b] for a,b in zip(off,off[1:]))
    need(cnt[0]==cnt[4] and 1<=cnt[5]<4096 and cnt[7]==cnt[5]
         and all(len(sections[k])==size*cnt[k] for k,size in ((4,10),(5,14),(7,7),(8,11))),
         "S4/S5/S7/S8 section width or count")
    loc=read_coords(sections[0],sections[1],cnt[0],cnt[1])
    far=read_coords(sections[2],sections[3],cnt[2],cnt[3])
    need(all(a[0]<=b[0] for a,b in zip(loc,loc[1:])),"Road017 S0 is not monotone on the X axis")
    need(len(set(far))==len(far),"duplicate signed remote points")
    rows=tuple(ROW5.iter_unpack(sections[5]))
    ownership={}
    incidence={}
    head=0
    while head<cnt[4]:
        j=10*head
        prefix,sides=sections[4][j:j+2]
        deg=prefix&15
        wide=deg>4
        need(1<=deg<=8 and head+int(wide)<len(loc),"invalid S4 head degree")
        if wide:
            need(prefix==deg and sections[4][j+2:j+4]==b"\0\0" and loc[head+1]==(*loc[head][:2],0),
                 "invalid physical S4 continuation")
            indices=struct.unpack_from("<8H",sections[4],j+4)
        else:
            need(not sides,"unexpected narrow S4 high-byte")
            sides=prefix>>4
            indices=struct.unpack_from("<4H",sections[4],j+2)
        need(not any(indices[deg:]) and not sides>>deg and len(set(indices[:deg]))==deg,"S4 slot alias or tail")
        arms=[]
        for slot,e in enumerate(indices[:deg]):
            side=(sides>>slot)&1
            need(e<len(rows) and (e,side) not in incidence and not rows[e][0]&(0x1000<<side)
                 and rows[e][4+side]==head and rows[e][2+side]&(1<<slot)
                 and not rows[e][2+side]>>deg,"S4 disagrees with typed S5 ownership or mask span")
            arms.append((e,side))
            incidence[e,side]=(head,slot)
        ownership[head]=tuple(arms)
        head+=1+int(wide)
    need(len({loc[h] for h in ownership})==len(ownership),"duplicated signed local head")
    used=set()
    for e,(flags,operation,ma,mb,ai,bi,w) in enumerate(rows):
        need(not flags&~0x337f and flags&0x300 and flags&0x3000!=0x3000 and not operation and 0<w<65536,
             "unsupported local S5 flags/operation/length")
        for side,(i,m) in enumerate(((ai,ma),(bi,mb))):
            external=bool(flags & (0x1000<<side))
            if external:
                need(i<len(far) and m==255 and (e,side) not in incidence,"bad remote typed side")
                used.add(i)
            else:
                need((e,side) in incidence and incidence[e,side][0]==i,"missing local S4 side")
    need(used==set(range(len(far))),"orphan remote typed side")
    named={}
    for e,tag,rd in ROW7.iter_unpack(sections[7]):
        need(not tag and e<len(rows) and e not in named,"not one exact plain S7 per physical S5")
        named[e]=rd
    need(list(named)==list(range(len(rows))),"S7 order missing exact physical S5")
    address=[]
    seen=set()
    for e,tag,rd,c,d,a in ROW8.iter_unpack(sections[8]):
        m=(c>>2&3,c&3)
        side=0 if m[1]==OFF else 1
        anchor=a|((c>>4)&3)<<16
        number=anchor+int(anchor%2!=m[side])
        need(not tag and d==0 and c>>6==0 and 0<number<1<<18
             and m.count(OFF)==1 and m[side] in (0,1)
             and named.get(e)==rd and not rows[e][0]&0x3000
             and (e,side) not in seen,"not an exact local S8 singleton matching S7")
        seen.add((e,side))
        address.append((e,side,rd,number))
    need(address==sorted(address),"S8 slot order not canonical")
    return Page(sections,cnt,loc,far,ownership,rows,named,tuple(address))


def expected_rules(src,nodes,edges,head_arms):
    # Second implementation: compare authored rules against the named arms
    # independently parsed from S4. A held tagged record is never projected.
    rows=src["records"]
    need(type(rows) is list and len(rows)<=256,"bounded source policy list")
    seen=set()
    pairs,markers=set(),set()
    allowed_only={}
    ledger=[]
    for record in rows:
        o=record["original"]
        ident=(o["type"],o["id"],o["version"])
        need(ident[:2] not in seen,"duplicate source policy identity")
        seen.add(ident[:2])
        k,b=record["kind"],record["binding"]
        t,m=o["tags"],o["members"]
        if k=="hold":
            need(b is None,"held policy must stay unprojected")
            if any(x[0]=="way" and x[2]=="via" for x in m):
                status="via-way-history-not-local"
            elif "barrier" in t:
                status="barrier-policy-unconfirmed"
            elif "access" in t or any(x.startswith("motor_vehicle:") for x in t):
                status="access-policy-unconfirmed"
            elif any("conditional" in x or x=="except" for x in t):
                status="scope-conditional-or-exempt"
            else:
                status="source-semantics-unresolved"
        elif k=="veto_departure":
            e,s=b
            need(e in edges and num(s,0,1) and ident==("way",edges[e][5],edges[e][6])
                 and t=={"oneway":("-1","yes")[s]} and not m
                 and sum(q[5]==o["id"] for q in edges.values())==1,"unproved departure marker source")
            markers.add((e,s))
            status="direction-veto-projected"
        else:
            h,(a,s),(d,j)=b
            modes={"no_turn":("no_left_turn","no_right_turn","no_straight_on"),
                   "only_turn":("only_left_turn","only_right_turn","only_straight_on")}
            need(k in modes and a!=d and h in head_arms and (a,s) in head_arms[h] and (d,j) in head_arms[h]
                 and set(t)=={"type","restriction"} and t["type"]=="restriction" and t["restriction"] in modes[k]
                 and ident[0]=="relation" and m==[["way",edges[a][5],"from"],["node",nodes[h][5],"via"],
                                                  ["way",edges[d][5],"to"]]
                 and all(sum(edges[e][5]==edges[z][5] for e,_ in head_arms[h])==1 for z in (a,d)),
                 "turn policy lacks exact typed source incidence")
            if k=="no_turn":
                pairs.add((h,a,d))
            else:
                need(allowed_only.get((h,a),d)==d,"conflicting only-turn exits")
                allowed_only[h,a]=d
                pairs.update((h,a,e) for e,_ in head_arms[h] if e not in (a,d))
            status="local-pair-projected"
        ledger.append(dict(source=o,binding=b,status=status,record_id="/".join(map(str,ident))))
    for (h,a),d in allowed_only.items():
        need((h,a,d) not in pairs and next((e,s) for e,s in head_arms[h] if e==d) not in markers,
             "only-turn source target is vetoed")
    return pairs,markers,sorted(ledger,key=lambda a:a["record_id"])


def geometry_normalized(raw,page):
    # Strip only named/address byte sections and restore each tail offset.
    # This is a comparator projection; it is *not* the resource identity.
    n=46+sum(map(len,page.sections[:6]))
    suffix=b"".join(struct.pack("<HH",n,0) for _ in range(5))
    return raw[:24]+suffix+b"\0\0"+b"".join(page.sections[:6])


def analyze(pages, source, layout):
    gs,nodes,srcedges,nodelook,edgelook=source_indexes(source)
    roads,names=street_domain(source)
    expected_addresses=claims(source)
    need(set(pages)==set(gs["parcels"]) and layout in gs["layouts"],"wrong physical page set or layout")
    cfg=gs["layouts"][layout]
    parsed={p:read_page(blob) for p,blob in sorted(pages.items())}
    keys,by_edge,heads,arms,reported,pairs,markers={},defaultdict(list),{}, {},{},set(),set()
    peer_groups={}
    edge_names={}
    for p,page in parsed.items():
        pid=gs["parcels"][p]
        label_of={}
        for e,row in enumerate(page.s5):
            ends=[page.end(e,s) for s in (0,1)]
            ns=[nodelook.get(t) for _,_,t in ends]
            need(all(q is not None and far==(q[1]!=p) for (far,_,_),q in zip(ends,ns)),
                 "signed local/external endpoint is not a claimed physical source")
            a,b=ns
            flags=row[0]
            edge=edgelook.get((a[0],b[0],flags>>3&15,flags&7))
            need(edge is not None and length(a[2:4],b[2:4])==row[-1],"physical S5 metric/typed pair mismatch")
            name=edge[0]
            rd=page.s7[e]
            need(rd==names[name],"physical S7 road owner not in exact source")
            label_of[e]=name
            s5_key=pid<<12|e
            owner=dict(edge=name,part=p,parcel=pid,ordinal=e,s5_key=s5_key,metric=row[-1],flags=flags&~0x3000,
                       ends=[],source_occurrence=edge[5:],rd=rd,street_id=roads[rd]["street_id"])
            for s,(far,index,typed) in enumerate(ends):
                slot=None if far else page.heads[index].index((e,s))
                owner["ends"].append(dict(side=s,ordinal=index,slot=slot,typed_xyz=list(typed),
                                          node=ns[s][0],foreign=far))
                if not flags&(0x100<<(1-s)):
                    markers.add((name,s,p))
            by_edge[name].append(owner)
            keys[s5_key]=owner
        need(list(label_of.values())==cfg["edge_order"][p],"mixed physical S5 layout")
        edge_names[p]=label_of
        for h,ref in page.heads.items():
            typed=list(page.local[h])
            n=nodelook.get(tuple(typed))
            need(n is not None and n[1]==p and n[0] not in arms,"typed S4 source mismatch")
            aa=tuple((label_of[e],s) for e,s in ref)
            arms[n[0]]=aa
            need([e for e,s in aa]==cfg["arm_order"][n[0]],"mixed S4 arm order")
            record=dict(part=p,parcel=pid,ordinal=h,node=n[0],typed_xyz=typed,arms=[])
            for slot,(e,s) in enumerate(ref):
                w=keys[pid<<12|e]
                record["arms"].append(dict(s5_key=w["s5_key"],edge=w["edge"],side=s,slot=slot,rd=w["rd"],
                                           street_id=w["street_id"]))
                for k,(incoming,_) in enumerate(aa):
                    if k!=slot and page.s5[e][2+s]&(1<<k):
                        pairs.add((n[0],incoming,w["edge"]))
            heads[pid<<12|h]=record
        for e,s,rd,q in page.s8:
            name=label_of[e]
            wanted=expected_addresses.get((name,s))
            need(wanted is not None and wanted["part"]==p and wanted["rd"]==rd and wanted["number"]==q
                 and (name,s) not in reported,"S8 differs from explicit source survey")
            reported[name,s]=dict(**wanted,ordinal=e,s5_key=pid<<12|e)
    need(set(arms)==set(nodes) and set(by_edge)==set(srcedges),"source vertex or edge omitted")
    for label, copies in by_edge.items():
        _,a,b,*_=srcedges[label]
        expected={nodes[a][1],nodes[b][1]}
        need(len(copies)==len(expected) and {o["part"] for o in copies}==expected,"missing/extra reciprocal copy")
        if len(copies)==2:
            a,b=copies
            need((a["metric"],a["flags"],a["rd"],[u["typed_xyz"] for u in a["ends"]])==
                 (b["metric"],b["flags"],b["rd"],[u["typed_xyz"] for u in b["ends"]]) and
                 all(u["foreign"] != v["foreign"] for u,v in zip(a["ends"],b["ends"])),
                 "reciprocal physical S5 metadata or S7 name differs")
            peer_groups[a["s5_key"]]=b["s5_key"]
            peer_groups[b["s5_key"]]=a["s5_key"]
    want_pairs,want_markers,coverage=expected_rules(gs,nodes,srcedges,arms)
    want_markers={(e,s,item["part"]) for e,s in want_markers for item in by_edge[e]}
    need(pairs==want_pairs and markers==want_markers,"binary route policy differs from original source ledger")
    need(set(reported)==set(expected_addresses),"surveyed S8 singleton missing from actual pages")
    ordered=sorted(keys.values(),key=lambda o:(o["edge"],o["part"]))
    return dict(owners=ordered,heads=heads,addresses=sorted(reported.values(),key=lambda o:(o["parcel"],o["ordinal"],o["side"])),
                roads=roads,peers=peer_groups,source_geometry=gs,source_coverage=coverage,
                denied=pairs,veto=markers,edge_names=edge_names,
                legacy_projection={p:geometry_normalized(pages[p],q) for p,q in parsed.items()},
                pages={gs["parcels"][p]:pages[p] for p in parsed},
                source_declarations=source,pages_in_order=dict(sorted(pages.items())),
                metrics={o["edge"]:o["metric"] for o in ordered})


def common_prefix(revision,edition):
    need(all(type(s) is str and re.fullmatch(r"[0-9a-f]{64}",s) for s in (revision,edition)),
         "need full disabled edition and physical revision")
    vals=("NON-DRIVABLE","FICT-MAP017","G"+revision[:13],"E"+edition[:13],"NO-OEM-VERSION")
    return b"".join(v.encode("ascii").ljust(16,b"\0") for v in vals)+bytes(4)


def bind(pages,source,layout):
    graph=analyze(pages,source,layout)
    psha={p:sha(b) for p,b in sorted(pages.items())}
    src_sha=sha(canonical(source))
    revision=sha(canonical(["road-physical-017",layout,psha]))
    edition=sha(canonical(["shared-fictional-map-017",revision,src_sha]))
    b=dict(schema=BIND_SCHEMA,base_commit=BASE,scope=GEOMETRY_SCOPE,release=HOLD,layout=layout,
           source=source,source_sha256=src_sha,page_sha256=psha,revision_sha256=revision,edition_sha256=edition,
           common_prefix_sha256=sha(common_prefix(revision,edition)),native_provider=False,
           owners=graph["owners"],heads=[dict(s4_key=k,**a) for k,a in sorted(graph["heads"].items())],
           peers=[list(t) for t in sorted(graph["peers"].items())],addresses=graph["addresses"],
           metric_sha256=sha(canonical(graph["metrics"])),source_coverage=graph["source_coverage"])
    graph.update(revision_sha256=revision,edition_sha256=edition,graph_sha256=revision,source_sha256=src_sha,
                 common_prefix=common_prefix(revision,edition),layout=layout,binding=b,page_sha256=psha,release=HOLD)
    return graph


def open_layout(path, *, expected_edition=None, expected_revision=None):
    """Return independently verified, byte-derived layout for bounded consumers."""
    path=Path(path)
    need(path.is_dir() and not path.is_symlink(),"ordinary private layout directory required")
    raw=bounded(path/"binding.json",500_000)
    stored=unique_json(raw)
    need(type(stored) is dict and stored.get("schema")==BIND_SCHEMA and stored.get("release")==HOLD and
         stored.get("native_provider") is False,"not a disabled Road017 binding")
    src=stored["source"]
    gs=geometry_source(src)
    parts=set(gs["parcels"])
    need(all(token(p) for p in parts) and {p.name for p in path.iterdir()}==
         {"binding.json"}|{p+".NON_DRIVABLE.page" for p in parts},"missing or foreign layout member")
    pages={p:bounded(path/(p+".NON_DRIVABLE.page"),16_384) for p in sorted(parts)}
    graph=bind(pages,src,stored["layout"])
    need(graph["binding"]==stored and raw==canonical(stored),"stale or altered binding for exact map bytes")
    need(expected_edition is None or expected_edition==graph["edition_sha256"],"foreign disabled edition")
    need(expected_revision is None or expected_revision==graph["revision_sha256"],"foreign physical revision")
    return graph
