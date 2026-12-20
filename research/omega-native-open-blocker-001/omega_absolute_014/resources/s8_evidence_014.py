#!/usr/bin/env python3
"""Compile evidence-bound, non-installable S8 on a pinned fictional control graph.

The graph, civic claims and vehicle observations are separate inputs.
SHA-256 binds exact revisions; it does not corroborate a real address.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from fractions import Fraction
from hashlib import sha256
import importlib.util
from itertools import product
import json
import math
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

BASE = "288cf80cd6c202a3af82839ab9ba3f97dd750842"
TREE = Path("research/omega-native-open-blocker-001")
AUTHOR = TREE / "omega_absolute_013/resources/s8_author_013.py"
AUTHOR_SHA = "b01f771bd5c010bf95662f5f0e2fba595dbe0d715ffb6b7db3bdf16a626527a7"
LOCK_SHA = "dec8742ee5ef08eb83b0ee47077b738513d55390f6d7bf7677082b30cfd3d19d"
HERE = Path(__file__).resolve().parent
SCOPE = "OMEGA014-FICTIONAL-NONDRIVABLE"
NAMES = ("GRAPH-014.fixture.json", "CIVIC-014.fixture.json", "SURVEY-014.fixture.json")
SCHEMAS = ("omega014-fictional-graph-v1", "omega014-fixture-civic-v1", "omega014-fixture-survey-v1")
OFF = (3, 0, 0)
WIRE = struct.Struct("<HBI")
LIMIT = 1 << 18


def need(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return sha256(raw).hexdigest()


def pretty(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("ascii")


def bounded(path, extent=2**20):
    import stat
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_nlink==1, "input not a regular unaliased file")
        raw=f.read(extent+1)
    need(0<len(raw)<=extent, "fixture document exceeds bounded control extent")
    return raw


def parse(raw):
    def pairs(items):
        out=dict(items)
        need(len(out)==len(items), "duplicate JSON key")
        return out
    def bad(_):
        raise ValueError("nonfinite JSON literal")
    return json.loads(raw,object_pairs_hook=pairs,parse_constant=bad)


def inputs(path=HERE):
    raw=bounded(path/"INPUTS-014.fixture.json")
    need(sha(raw)==LOCK_SHA, "unapproved fictional input lock")
    lock=parse(raw)
    need(lock["schema"]=="omega014-input-lock-v1" and lock["scope"]==SCOPE and
         set(lock["documents"])==set(NAMES), "invalid input lock")
    docs=[bounded(path/n) for n in NAMES]
    need(all(sha(raw)==lock["documents"][n] for n,raw in zip(NAMES,docs,strict=True)),
         "fixture bytes changed under the approved input lock")
    values=[parse(raw) for raw in docs]
    need(all(doc["schema"]==s and doc["scope"]==SCOPE for doc,s in zip(values,SCHEMAS,strict=True)),
         "fixture schema or scope changed")
    need(values[2]["graph_document_sha256"]==sha(docs[0]), "survey belongs to a different graph document")
    return (*values,lock)


def exact_base(repo):
    git=["git","--no-replace-objects","-C",str(repo)]
    rev=subprocess.check_output(git+["rev-parse","HEAD"],text=True,timeout=12).strip()
    if rev!=BASE:
        subprocess.run(git+["merge-base","--is-ancestor",BASE,"HEAD"],check=True,timeout=12)


def frozen(repo):
    p=repo/AUTHOR
    raw=bounded(p)
    need(sha(raw)==AUTHOR_SHA, "wrong frozen 013 S8 author helper")
    s=importlib.util.spec_from_file_location("omega014_frozen_author",p)
    mod=importlib.util.module_from_spec(s)
    sys.modules[s.name]=mod
    exec(compile(raw,str(p),"exec"),vars(mod))
    return mod,mod.load_layout(repo)


def point(seq):
    need(isinstance(seq,(list,tuple)) and len(seq)==2 and
         all(type(v) is int and 0<v<=250_000 for v in seq), "outside positive fictional coordinate lattice")
    return tuple(seq)


@dataclass(frozen=True)
class Road:
    parcel: int
    edge: int
    rd: int
    city: int
    design: str
    source: tuple
    storage: tuple
    heads: tuple
    xy: tuple
    length: int

    @property
    def key(self):
        return self.parcel << 12 | self.edge


@dataclass(frozen=True)
class Witness:
    site: str
    road: Road
    q: int
    side: int
    cls: int
    join: tuple


def prepare_graph(g,author,layout):
    owners={}
    for row in g["owners"]:
        city,rd,street=(row[k] for k in ("city","rd","street"))
        need(type(city)is int and 0<=city<2**16 and type(rd)is int and 0<=rd<2**16
             and rd not in owners and type(street)is str and bool(street), "invalid exact city/RD owner")
        owners[rd]=city,street
    need(0<len(g["parcels"])<=16 and bool(owners), "outside bounded fictional graph")
    pages,roads={},{}
    designs=set()
    for p in sorted(g["parcels"],key=lambda x:x["parcel"]):
        n=p["parcel"]
        need(type(n)is int and 0<=n<2**16 and n not in pages,"duplicate or invalid physical parcel")
        xy=sorted(point(pt) for pt in p["nodes"].values())
        need(0<len(xy)==len(set(xy))<=256 and 0<len(p["edges"])<=96,
             "ambiguous or out-of-domain physical nodes")
        packed=[]
        for i,row in enumerate(p["edges"]):
            src,sto=tuple(row["source"]),tuple(row["storage"])
            need(len(src)==len(sto)==2 and src[0]!=src[1] and (src==sto or src==sto[::-1]) and
                 all(k in p["nodes"] for k in sto), "physical endpoints differ from source identity")
            ends=tuple(point(p["nodes"][k]) for k in sto)
            a,b=(xy.index(z) for z in ends)
            word=author.length_word(*ends)
            need(word%6==0 and (b!=a) and all((v-u)%6==0 for u,v in zip(*ends)),
                 "shape outside proven exact straight sixths")
            rd=row["rd"]
            name=row["design"]
            need(type(rd)is int and rd in owners and type(name)is str and name not in designs,
                 "graph owner or road identity invalid")
            designs.add(name)
            roads[n,i]=Road(n,i,rd,owners[rd][0],name,src,sto,(a,b),ends,word)
            packed.append((a,b,word,rd,(3,3),src==sto))
        page=author.provider_page(xy,packed)
        view=layout.Parcel.read(page)
        need(not view.sections[8] and not view.sections[9] and not view.sections[10],
             "empty disabled address and curve sections required before compilation")
        for edge,wire in enumerate(view.records(7)):
            road=roads[n,edge]
            need(WIRE.unpack(wire)==(edge,0,road.rd) and view.local(edge)==(*road.heads,road.length),
                 "serialized named S7/S5 and typed support disagree")
            for side,head in enumerate(road.heads):
                code, reserved,*refs=struct.unpack_from("<BB4H",view.sections[4],10*head)
                degree=code&15
                need(1<=degree<=4 and refs[:degree].count(edge)==1 and
                     (code>>(4+refs[:degree].index(edge)))&1==side,
                     "serialized S4 head did not corroborate ordered S5 ends")
        pages[n]=page
    graph_id=sha(pretty([[n,sha(raw)] for n,raw in pages.items()]))
    return owners,roads,pages,graph_id


def ordinal(label):
    if type(label)is not str or re.fullmatch("[1-9][0-9]{0,5}",label) is None:
        return None
    q=int(label)
    return q if q<LIMIT else None


def simple_path(path,author):
    need(2<=len(path)<=12 and len(set(path))==len(path), "degenerate_access_geometry")
    segments=tuple(zip(path,path[1:]))
    for i,(a,b) in enumerate(segments):
        for j,(c,d) in enumerate(segments):
            if j>i+1:
                need(not author.touches(a,b,c,d), "self_crossing_access_geometry")
    return segments


def witness(claim,proof,q,owners,roads,author):
    rd=claim["rd"]
    need(type(rd)is int and rd in owners and type(claim["city"])is int and
         owners[rd][0]==claim["city"], "civic_city_rd_binding_missing")
    need(type(proof["parcel"])is int and type(proof["edge"])is int and
         (proof["parcel"],proof["edge"]) in roads, "absent_physical_support")
    road=roads[proof["parcel"],proof["edge"]]
    need(type(proof["owner"])is int and proof["owner"]==road.rd==rd and
         proof["design"]==road.design and tuple(proof["source"])==road.source and
         tuple(proof["storage"])==road.storage, "different_civic_and_typed_physical_owners")
    need(proof["method"]=="fictional-vehicle-witness-v2" and proof["vehicle"]=="observed" and
         proof["barrier"]=="observed-clear", "vehicle_access_or_barrier_unconfirmed")
    path=tuple(point(pt) for pt in proof["path"])
    seg=simple_path(path,author)
    need(path[0]==point(claim["door"]), "civic_door_differs_from_survey_origin")
    s=proof["source_side"]
    need(s in ("left","right"), "surveyed_source_side_missing")
    side=(s=="right")^(road.source!=road.storage)
    a,b=road.xy
    need(author.in_segment(a,b,path[-1]) and
         all(author.cross(a,b,x)*(1 if not side else -1)>0 for x in path[:-1]),
         "survey_path_not_on_claimed_physical_side")
    need(all(not author.touches(c,d,*r.xy) for c,d in seg for r in roads.values() if r!=road),
         "survey_path_touches_competing_physical_road")
    pos=6*Fraction(path[-1][0]-a[0],b[0]-a[0])
    need(pos.denominator==1 and 0<=pos<=6, "outside_exact_position_lattice")
    return Witness(claim["site"],road,q,int(side),int(pos)+1,path[-1])


def qualify(civic,survey,owners,roads,author):
    claims,proofs=civic["claims"],survey["observations"]
    need(len(claims)<=512 and len(proofs)<=512, "bounded claims and observations exceeded")
    sites,proof_ids=set(),set()
    bykey,obs=Counter(),{}
    for c in claims:
        k=c["site"]
        need(type(k)is str and k and k not in sites, "duplicate civic site identity")
        sites.add(k)
        q=ordinal(c["number"])
        if q is not None and type(c["rd"]) is int and c["rd"] in owners and owners[c["rd"]][0]==c["city"]:
            bykey[c["rd"],q]+=1
    for p in proofs:
        k,uid=p["site"],p["approach_id"]
        need(k in sites and k not in obs and type(uid)is str and uid and uid not in proof_ids,
             "orphan or duplicate independent survey identity")
        proof_ids.add(uid)
        obs[k]=p
    valid,held={},{}
    for c in sorted(claims,key=lambda x:x["site"]):
        k=c["site"]
        q=ordinal(c["number"])
        try:
            need(q is not None, "outside_exact_numeric_S8_domain")
            need(c["declaration"]=="registry" and c["municipal_registry"]=="fictional-civic-v2",
                 "civic_authority_not_established")
            need(bykey[c["rd"],q]==1, "duplicate_or_unbound_exact_civic_key")
            need(k in obs, "no_independent_vehicle_survey")
            valid[k]=witness(c,obs[k],q,owners,roads,author)
        except ValueError as e:
            held[k]=str(e)
    return valid,held


def f32(x):
    return struct.unpack("<f",struct.pack("<f",x))[0]


def interval_class(a,b,q):
    logic=int(6*Fraction(q-a,b-a)+Fraction(1,2))+1
    numeric=int(f32(f32(f32(q-a)/f32(b-a))*f32(6))+.5)+1
    need(logic==numeric, "ambiguous_near_quantizer_rounding")
    return logic


def supported(group):
    need(len(group)<=64,"too many sites for conservative local span selection")
    bynum={w.q:w for w in group}
    need(len(bynum)==len(group),"duplicate physical-side claims")
    options=[(OFF,())]
    for w in group:
        if w.cls==4:
            options.append(((w.q%2,w.q,w.q),(w,)))
    for start,stop in product(group,repeat=2):
        if start.cls!=1 or stop.cls!=7 or start.q==stop.q or not -512<=stop.q-start.q<=511:
            continue
        lo,hi=sorted((start.q,stop.q))
        for mode in ((start.q%2,2) if start.q%2==stop.q%2 else (2,)):
            expected=[q for q in range(lo,hi+1) if mode==2 or q%2==mode]
            if not all(q in bynum for q in expected):
                continue
            hits=tuple(bynum[q] for q in expected)
            try:
                good=all(interval_class(start.q,stop.q,w.q)==w.cls for w in hits)
            except ValueError:
                continue
            if good:
                options.append(((mode,start.q,stop.q),hits))
    return options


def overlap(a,b):
    return (a!=OFF and b!=OFF and max(min(a[1:]),min(b[1:]))<=min(max(a[1:]),max(b[1:])))


def choose_sites(valid,held):
    groups=defaultdict(lambda:([],[]))
    for w in valid.values():
        groups[w.road.key][w.side].append(w)
    spans={}
    admitted={}
    for k,(left,right) in sorted(groups.items()):
        x=[]
        for (a,aa),(b,bb) in product(supported(left),supported(right)):
            if not overlap(a,b):
                x.append((len(aa)+len(bb),(a,b),tuple(aa+bb)))
        max_n=max(z[0] for z in x)
        best=[(span,sites) for n,span,sites in x if n==max_n]
        alternatives={tuple(sorted(w.site for w in sites)) for _,sites in best}
        if len(alternatives)!=1:
            for site in left+right:
                held[site.site]="ambiguous_equally_supported_native_ranges"
            continue
        span,sites=min(best,key=lambda z:z[0])
        if sites:
            spans[k]=span
            admitted.update({w.site:w for w in sites})
        for w in left+right:
            if w.site not in admitted:
                reason="singleton_requires_exact_midpoint" if w.cls not in (1,4,7) else "no_complete_native_span_or_sparse_endpoints"
                if w.cls==4: reason="would_overlap_other_physical_slot_or_maximal_span"
                held[w.site]=reason
    return spans,admitted


def read_rows(raw):
    """Independent S8 read logic: separate from historical author bit encoder."""
    off,cnt=struct.unpack_from("<HH",raw,32)
    end,_=struct.unpack_from("<HH",raw,36)
    need(off<=end<=len(raw) and end-off==cnt*11,"independent S8 extent mismatch")
    out={}
    for first in range(off,end,11):
        e,tag,rd,fields,lo,anchor=struct.unpack_from("<HBIBBH",raw,first)
        modes=((fields//4)%4,fields%4)
        base=anchor+65536*((fields//16)%4)
        du=lo+(fields//64)*256
        d=du-1024 if du>=512 else du
        ss=out.setdefault((e,rd),[OFF,OFF])
        need(tag==0 and modes.count(3)==1, "unknown S8 flags or split contract")
        i=0 if modes[0]!=3 else 1
        mode=modes[i]
        start=base+int(mode in (0,1) and base%2!=mode)
        need(ss[i]==OFF and 0<start<LIMIT and 0<start+d<LIMIT,"duplicate S8 slot or numeric extent")
        ss[i]=(mode,start,start+d)
    return {k:tuple(v) for k,v in out.items()}


def collect_wire(pages,roads):
    table=defaultdict(list)
    for p,raw in pages.items():
        for (edge,rd),ss in read_rows(raw).items():
            need((p,edge) in roads and roads[p,edge].rd==rd and not overlap(*ss),
                 "wire owner, physical key or independent range overlap differs")
            for side,(mode,a,b) in enumerate(ss):
                if mode==3:
                    continue
                road=roads[p,edge]
                for q in range(min(a,b),max(a,b)+1):
                    if mode==2 or q%2==mode:
                        cls=4 if a==b else interval_class(a,b,q)
                        t=(cls-1)*Fraction(1,6)
                        pos=tuple(int(x+t*(y-x)) for x,y in zip(*road.xy))
                        obj=dict(city=road.city,rd=rd,number=q,physical_s5_key=road.key,
                                 parcel=p,edge=edge,slot=side,range_class=cls,xy=list(pos),
                                 offset=(cls-1)*road.length//6)
                        table[(road.city,rd,q)].append(obj)
    need(all(len(v)==1 for v in table.values()),"ambiguous exact civic key in independently decoded output")
    return {k:v[0] for k,v in table.items()}


def build_data(repo,*,docs=None):
    auth,layout=frozen(repo)
    g,c,s,lock=inputs() if docs is None else docs
    need(g["scope"]==c["scope"]==s["scope"]==SCOPE,"authoring real evidence is not enabled")
    owners,roads,base,graph_id=prepare_graph(g,auth,layout)
    valid,held=qualify(c,s,owners,roads,auth)
    spans,admitted=choose_sites(valid,held)
    numeric=layout.helper(repo,"numeric")
    pages={}
    for p,raw in base.items():
        before=layout.Parcel.read(raw)
        s8=[]
        for k,wire in enumerate(before.records(7)):
            road=roads[p,k]
            if road.key in spans:
                s8.extend(layout.authored_rows(wire,spans[road.key],numeric,split=True))
        pages[p]=layout.reframe(raw,b"".join(s8))
        need(layout.reframe(pages[p],b"")==raw,"non-address baseline changed")
    native_like=collect_wire(pages,roads)
    need(len(native_like)==len(admitted) and len(held)+len(admitted)==len(c["claims"]),
         "readback admitted a different set of civic addresses")
    for w in admitted.values():
        road=w.road
        decoded=native_like.get((road.city,road.rd,w.q),{})
        need((decoded.get("physical_s5_key"),decoded.get("slot"),decoded.get("range_class"),decoded.get("xy"))==
             (road.key,w.side,w.cls,list(w.join)),"readback does not reproduce independently supplied approach")
    misses={ (owners[x["rd"]][0],x["rd"],ordinal(x["number"])) for x in c["claims"]
             if x["site"] in held and type(x["rd"])is int and x["rd"] in owners and ordinal(x["number"]) is not None}
    need(not misses & native_like.keys(),"a held pure numeric claim was silently accepted")
    # Check invented numbers inside/between ranges as well as real fixture rejects.
    misses.update((owners[0][0],0,q) for q in (101,105,300,502,506,719,721,999))
    need(not misses & native_like.keys(),"negative control overlaps admitted wire set")
    return auth,layout,lock,roads,base,pages,held,native_like,misses,graph_id


def stock(repo,modules,d):
    auth,layout,_,roads,base,pages,_,expected,misses,_=d
    layout.helper(repo,"turn")
    address=layout.helper(repo,"address")
    _,m=layout.helper(repo,"runtime").lab(repo,modules)
    _,_,F,reader=m
    typed={}
    combo=defaultdict(lambda:(bytearray(),{}))
    for p,page in pages.items():
        xy=sorted({pt for (q,_),r in roads.items() if q==p for pt in r.xy})
        rr=[(r.heads[0],r.heads[1],r.length) for (q,_),r in roads.items() if q==p]
        if len(xy)!=layout.Parcel.read(page).idx[0][1]:
            raise ValueError("stock lab requires every S0 used by physical support")
        lines=auth.native_points(F,reader,layout,page,xy,rr)
        typed.update({p<<12|e: value for e,value in lines.items()})
        for rd in sorted({r.rd for (q,_),r in roads.items() if q==p}):
            blob,recs,_=layout.native_collect(m,page,p,rd,address)
            b0,c0=combo[rd]
            need(not set(recs)&set(c0),"physical key reused across pages")
            b0.extend(blob)
            c0.update(recs)
    hits=[]
    for (city,rd,q),w in sorted(expected.items()):
        bb,rs=combo[rd]
        choice,ob=address.candidate_choice(m,bytes(bb),rs,q)
        need(choice is not None and choice[1:]==(w["physical_s5_key"],w["slot"]) and
             ob["eligible_candidate_sides"]==1,"stock selected another physical S5 or slot")
        cls,_=address.quantizer(m,bytes(bb),rs,choice,q,True)
        xy,off,_=auth.native_position(F,typed,choice[1],cls)
        need(cls==w["range_class"] and list(xy)==w["xy"] and off==w["offset"],
             "stock position differs from separately attested surveyed join")
        hits.append(w)
    for _,rd,q in sorted(misses):
        bb,rs=combo[rd]
        choice,neg=address.candidate_choice(m,bytes(bb),rs,q)
        need(choice is None and neg["key_untouched"],"stock wrote a false physical match")
    return dict(state="executed_detached_unchanged_stock",positives=hits,exact_misses=len(misses),
                same_owner_multiple_parcels=True,live_provider=False,completed_destination=False)


def files_of(base,pages):
    return {f"{kind}-{p:03d}.raw":b for kind,doc in (("BASELINE",base),("AUTHORED",pages))
            for p,b in doc.items()}


def make_report(d,native,held):
    _,layout,lock,roads,base,pages,reject,tbl,neg,graph_id=d
    return dict(schema="omega014-evidence-bound-s8-v1",base=BASE,scope=SCOPE,
                graph_sha256=graph_id,source_sha256=lock["documents"],source_lock_sha256=LOCK_SHA,
                files={k:sha(b) for k,b in files_of(base,pages).items()},physical_S5=len(roads),
                S8_rows=sum(layout.Parcel.read(x).idx[8][1] for x in pages.values()),
                civic_claims=len(reject)+len(tbl),emitted_numeric_claims=len(tbl),
                withheld_claims=len(reject),withheld_reasons=dict(Counter(reject.values())),
                independent_output_queries=len(tbl),independent_numeric_miss_controls=len(neg),
                native=native,held_h26=held,real_production_artifacts=0,accepted_gates=[],iso_created=False,
                status="BLOCKER 001 / NO_GO")


def lookup(d,out,wanted,city,rd,number):
    _,_,_,roads,base,pages,_,_,_,graph=d
    need(graph==wanted,"lookup rejected: different physical graph revision")
    rebuilt=files_of(base,pages)
    stored={k:bounded(out/k) for k in rebuilt}
    need(all(stored[k]==rebuilt[k] for k in rebuilt),"lookup rejected: mixed or modified evidence-bound parcel")
    report=parse(bounded(out/"RECEIPT.json"))
    need(report["graph_sha256"]==graph and report["files"]=={k:sha(b) for k,b in stored.items()},
         "lookup rejected: receipt not bound to the same graph and exact wire")
    q=ordinal(number)
    need(q is not None,"lookup rejected: unsupported house number; no suffix/zero normalization")
    hit=collect_wire({p:stored[f"AUTHORED-{p:03d}.raw"] for p in pages},roads).get((city,rd,q))
    return dict(scope="fictional_offline_s8_byte_reader",graph_sha256=graph,match=hit,
                live_provider=False,usable_for_navigation=False)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    b=sub.add_parser("build")
    q=sub.add_parser("lookup")
    for a in (b,q):
        a.add_argument("--repo",required=True,type=Path)
        a.add_argument("--out",required=True,type=Path)
    b.add_argument("--modules",type=Path)
    b.add_argument("--held",type=Path)
    q.add_argument("--graph-sha256",required=True)
    q.add_argument("--city",type=int,required=True)
    q.add_argument("--rd",type=int,required=True)
    q.add_argument("--number",required=True)
    args=p.parse_args()
    try:
        exact_base(args.repo)
        d=build_data(args.repo)
        if args.action=="lookup":
            report=pretty(lookup(d,args.out,args.graph_sha256,args.city,args.rd,args.number))
        else:
            auth,layout,_,_,base,pages,*_=d
            h=layout.hold(args.held) if args.held else None
            n=stock(args.repo,args.modules,d) if args.modules else dict(state="not_executed")
            report=pretty(make_report(d,n,h))
            auth.private_write(args.out,{**files_of(base,pages),"RECEIPT.json":report})
    except (KeyError,TypeError,ValueError,ArithmeticError,OSError,subprocess.SubprocessError) as e:
        p.exit(2,f"refused: {e}\n")
    sys.stdout.buffer.write(report)


if __name__=="__main__":
    main()
