#!/usr/bin/env python3
"""Write a complete, fictional decoded S8 parcel. No driveable map or OEM header."""
from __future__ import annotations

import argparse
from copy import deepcopy
from fractions import Fraction
from hashlib import sha256
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

BASE = "ba7a065e29b121d5e3042fecd96a658ebe558119"
TREE = Path("research/omega-native-open-blocker-001")
LAYOUT = TREE / "omega_absolute_012/resources/s8_layout_012.py"
LAYOUT_SHA = "aa09fb57603a375db49b28157bf24e3f9d80b248649f98d1257fa1b8ff5ae731"
FIXTURE_SHA = "ee0f91d5191de8f65da131e2e30225fcb6922a879cf644427717f2b28d7bcead"
FIXTURE_FILE = "AUTHOR-S8-FIXTURE-013.json"
SCHEMA = "omega013-author-s8-v1"
OFF = (3, 0, 0)


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(b):
    return sha256(b).hexdigest()


def load_layout(repo):
    p = repo / LAYOUT
    raw = p.read_bytes()
    need(digest(raw) == LAYOUT_SHA, "wrong frozen OMEGA012 S8 helper")
    s = importlib.util.spec_from_file_location("o13_frozen_s8_layout", p)
    mod = importlib.util.module_from_spec(s)
    sys.modules[s.name] = mod
    exec(compile(raw, str(p), "exec"), vars(mod))
    return mod


def load_fixture(path=None):
    raw = (path or Path(__file__).with_name(FIXTURE_FILE)).read_bytes()
    need(digest(raw) == FIXTURE_SHA, "synthetic witness file identity differs")
    return json.loads(raw)


def cross(a, b, p):
    return (b[0]-a[0])*(p[1]-a[1])-(b[1]-a[1])*(p[0]-a[0])


def in_segment(a, b, p):
    return cross(a,b,p)==0 and all(min(x,y)<=z<=max(x,y) for x,y,z in zip(a,b,p, strict=True))


def touches(a,b,c,d):
    """Closed segments. For a survey approach any other road touch is disallowed."""
    sides = (cross(a,b,c),cross(a,b,d),cross(c,d,a),cross(c,d,b))
    return (in_segment(a,b,c) or in_segment(a,b,d) or in_segment(c,d,a) or in_segment(c,d,b)
            or (sides[0]*sides[1] < 0 and sides[2]*sides[3] < 0))


def length_word(a,b):
    # Independent horizontal fixture reference: WGS84 equatorial scale in
    # survey feet, scaled by cosine of the latitude in 1e-5 degree units.
    need(a[1]==b[1] and a!=b, "fixture roads must be non-degenerate horizontals")
    rad = math.pi / 18_000_000
    return math.floor(abs(b[0]-a[0])*math.cos(a[1]*rad)*6378137*rad*(3937/1200)+.5)


def prepare(fixture, *, permit_position_mismatch=False):
    """Strict fictional surveyed subset, not a geographic inference routine."""
    need(fixture["key"]=="FICTIONAL S8 LOCAL LAB ONLY", "unrecognized fictional scope")
    nodes = {k: tuple(v) for k,v in fixture["nodes"].items()}
    xy = sorted(nodes.values())
    need(len(set(xy))==len(xy), "ambiguous fixture physical coordinate")
    roads = []
    for r in fixture["roads"]:
        stored, src = r["storage"], r["source"]
        need(src==stored or src==stored[::-1], "source endpoints disagree with physical support")
        a,b = (nodes[i] for i in stored)
        w = length_word(a,b)
        need(w%6==0, "fixture length is outside the exact sixths control domain")
        need(type(r["owner"]) is int and 0<=r["owner"]<len(fixture["rd"]) and
             len(r["modes"])==2 and all(type(i) is int and i in range(4) for i in r["modes"]),
             "unknown address context or range mode")
        roads.append((xy.index(a),xy.index(b),w,r["owner"],tuple(r["modes"]),src==stored))
    seen, ids, groups = set(), set(), {}
    for site_id, rd, e, side, label, door, join in fixture["sites"]:
        need(site_id not in ids, "duplicate independent survey identity")
        ids.add(site_id)
        need(type(e) is int and 0<=e<len(roads) and type(side) is int and side in (0,1),
             "invalid physical edge/side")
        a,b,w,owner,modes,_ = roads[e]
        need(type(rd) is int and rd==owner, "survey RD disagrees with exact physical S7 owner")
        need(type(label) is str and re.fullmatch("[1-9][0-9]{0,5}",label) is not None,
             "suffix, leading zero or unsupported numeric address")
        q = int(label)
        need((rd,q) not in seen, "duplicate exact city/street/number has no proven ordering")
        seen.add((rd,q))
        mode = modes[side]
        need(mode==2 or mode in (0,1) and q%2==mode, "site is incompatible with surveyed parity mode")
        a,b = xy[a],xy[b]
        door,join = tuple(door),tuple(join)
        # For this fictional town's data contract the caller provides the
        # approach. Never assign by nearest XY or use real-road side heuristics.
        need(in_segment(a,b,join) and door[0]==join[0] and
             cross(a,b,door)*(1 if side==0 else -1)>0, "no corroborated approached storage side")
        need(all(not touches(door,join,xy[x],xy[y]) for k,(x,y,*_) in enumerate(roads) if k!=e),
             "competing physical approach with the same surveyed doorway")
        pos = Fraction(join[0]-a[0], b[0]-a[0])
        want_word = pos*w
        need(want_word.denominator==1 and (pos*6).denominator==1,
             "survey not representable by exact native sixths")
        groups.setdefault((e,side), []).append(dict(site=site_id,number=q,owner=rd,edge=e,side=side,
                                                  position_q=int(pos*6)+1,offset=int(want_word),xy=join))
    spans=[]
    for e,(*_,modes,_) in enumerate(roads):
        ss=[]
        for s,mode in enumerate(modes):
            group=sorted(groups.get((e,s),[]),key=lambda site:site["position_q"])
            if mode==3:
                need(not group, "inactive side accompanied by surveyed sites")
                ss.append(OFF)
                continue
            need(group and len({i["position_q"] for i in group})==len(group), "missing or duplicate surveyed site")
            nums=[i["number"] for i in group]
            expect_step=1 if mode==2 else 2
            need(len(nums)==1 or all(y-x==nums[1]-nums[0] for x,y in zip(nums,nums[1:]))
                 and abs(nums[1]-nums[0])==expect_step,
                 "implicit address interpolated without survey")
            # S8 signed ten-bit delta and 18-bit stored anchor: later the
            # independent numeric writer enforces the exact bit extent too.
            need(-512<=nums[-1]-nums[0]<=511 and max(nums)<(1<<18), "unsupported S8 numeric span")
            ss.append((mode,nums[0],nums[-1]))
        spans.append(tuple(ss))
    sites=sorted((x for group in groups.values() for x in group), key=lambda x:(x["owner"],x["number"]))
    for i in sites:
        q, spans_at = i["number"], spans[i["edge"]]
        first=next(((j,a,b) for j,(_,a,b) in enumerate(spans_at) if a!=b and min(a,b)<=q<=max(a,b)),None)
        cls=4 if first is None else math.floor(6*Fraction(q-first[1],first[2]-first[1])+Fraction(1,2))+1
        if not permit_position_mismatch:
            need(cls==i["position_q"], "ambiguous stock position against surveyed approach")
    return xy, roads, spans, sites


def provider_page(xy,roads):
    """Construct a disabled decoded fixture with exact typed S4/S5/S7."""
    pack = struct.pack
    s0 = b"".join(pack("<Hii",0,*p) for p in xy)
    head_refs = [[] for _ in xy]
    s5=[]
    s7=[]
    for e,(a,b,w,rd,_,_) in enumerate(roads):
        head_refs[a].append((0,e))
        head_refs[b].append((1,e))
        s5.append(pack("<HHBBHHI",4<<3,0,255,255,a,b,w))
        s7.append(pack("<HBI",e,0,rd))
    need(all(1<=len(v)<=4 for v in head_refs), "unsupported fictional S4 degree")
    s4 = b"".join(pack("<BB4H",len(v)|sum(s<<(4+j) for j,(s,_) in enumerate(v)),0,
                       *([e for _,e in v]+[0]*(4-len(v)))) for v in head_refs)
    groups = (s0,b"",b"",b"",s4,b"".join(s5),b"",b"".join(s7),b"",b"",b"")
    counts = (len(xy),0,0,0,len(xy),len(roads),0,len(roads),0,0,0)
    head = bytearray()
    off = 46
    for g,n in zip(groups,counts,strict=True):
        head.extend(pack("<HH",off,n))
        off+=len(g)
    return bytes(head)+b"\x00\x00"+b"".join(groups)


def encode(layout,numeric,base,roads,spans):
    before = layout.Parcel.read(base)
    r7 = before.records(7)
    rows=[]
    for prefix, slots in zip(r7,spans,strict=True):
        rows.extend(layout.authored_rows(prefix, slots, numeric, split=True))
    authored = layout.reframe(base,b"".join(rows))
    view=layout.Parcel.read(authored)
    need(view.records(8)==tuple(rows) and view.records(7)==r7 and not view.idx[9][1],
         "S8/7/9 structural mismatch")
    physical={}
    for r in rows:
        e,tag,rd=layout.ROW.unpack_from(r)
        need(not tag and rd==roads[e][3],"independent S8 owner scope mismatch")
        ss=physical.setdefault(e,[OFF,OFF])
        sx=layout.semantic(r)
        need(sx.count(OFF)==1,"independent reader requires one slot")
        j=1 if sx[0]==OFF else 0
        need(ss[j]==OFF,"independent reader found duplicate slot")
        ss[j]=sx[j]
    need([tuple(physical[e]) for e in range(len(roads))]==spans,"independent S8 provenance differs")
    need(layout.reframe(authored,b"")==base,"S8 removal did not reproduce disabled survey baseline")
    return authored


def native_points(F, reader, layout, page, xy, roads):
    typed={}
    view=layout.Parcel.read(page)
    norm=F["norm"](page)
    for e,(a,b,w,*_) in enumerate(roads):
        k = layout.target_proven(reader.read,page,view,e)
        need(list(k["coordinates"])==xy,"independent source S0 coordinates differ")
        line,steps=F["vertices"](norm,e,2)
        need(F["points"](line)==[xy[a],xy[b]] and list(F["chords"](line))==[w],
             "stock S5 endpoints or unmodified chord disagrees with independent source")
        typed[e]=(line,w,steps)
    return typed


def native_position(F,typed,e,cls):
    line,w,shape_steps=typed[e]
    if cls in (1,7):
        def setup(v):
            v.put(F["STACK"]+0x3c,line[:12])
            v.put(F["STACK"]+0x48,line[12:])
            v.put(F["NODE"]+2,struct.pack("<H",cls))
        b,v=F["run"](bytes(12),0xffedd4,0xffee0a,dict(r8=F["NODE"],r10=F["OUT"]),12,
                     stop=0xffeedc,setup=setup)
        need(v.regs()["r0"]==0 and b==(line[:12] if cls==1 else line[12:]),
             "native endpoint copy differs from typed endpoint")
        return F["points"](b)[0], (0 if cls==1 else w), shape_steps+v.steps
    _,v=F["run"](b"",0xffee0c,0xffee64,dict(r4=cls),0,stop=0xffee66,
                 setup=lambda v:v.put(F["STACK"]+0x28,struct.pack("<I",w)))
    off=v.regs()["r4"]
    need(off==(cls-1)*w//6,"unexpected stock offset")
    j,_,prior,pair,choose_steps=F["choose"](line,[w],off,False)
    b,steps=F["native_wrapper_tail"](pair,prior,off)
    need(j==0 and prior==0,"native shape did not retain the intended span")
    return F["points"](b)[0],off,shape_steps+v.steps+choose_steps+steps


def reject(probe, reason):
    try:
        probe()
    except ValueError as e:
        need(str(e)==reason,"negative rejected at an unintended boundary: "+str(e))
        return str(e)
    raise ValueError("negative was incorrectly accepted: "+reason)


def run(repo, modules, held):
    layout=load_layout(repo)
    f=load_fixture()
    xy,roads,spans,sites=prepare(f)
    base=provider_page(xy,roads)
    n=layout.helper(repo,"numeric")
    authored=encode(layout,n,base,roads,spans)
    layout.helper(repo,"turn")
    a=layout.helper(repo,"address")
    _,m=layout.helper(repo,"runtime").lab(repo,modules)
    _,_,F,reader=m
    typed=native_points(F,reader,layout,authored,xy,roads)
    collections={}
    old={}
    owners=sorted({s["owner"] for s in sites})
    for rd in owners:
        collections[rd]=layout.native_collect(m,authored,0,rd,a)
        old[rd]=layout.native_collect(m,base,0,rd,a)
        need(set(collections[rd][1])==set(old[rd][1]),"S8 created or removed a physical road candidate")
    positive=[]
    def query(rd,q,source):
        b,recs,_=source
        choice,p=a.candidate_choice(m,b,recs,q)
        return choice,p
    for s in sites:
        rd,e,q,side=(s[i] for i in ("owner","edge","number","side"))
        c,choose=query(rd,q,collections[rd])
        need(c is not None and c[1:]==(e,side) and choose["eligible_candidate_sides"]==1,
             "stock selector did not bind to the unique authored S5 and side")
        b,recs,_=collections[rd]
        cls,quant=a.quantizer(m,b,recs,c,q,True)
        point,off,steps=native_position(F,typed,e,cls)
        need((cls,point,off)==(s["position_q"],s["xy"],s["offset"]),
             "stock position disagrees with independently surveyed coordinate and offset")
        positive.append(dict(s,stock_xy=point,stock_offset=off,stock_exact_key=e,
                             stock_range_class=cls,stock_parity_side=c[2],
                             stock_numeric_interval_side=quant["native_first_numeric_interval_side"],
                             stock_steps=steps+choose["stock_steps"]+quant["stock_steps"]))
    negatives={}
    for name,rd,q,src in (("before_s8",0,104,old[0]),
                          ("other_city_range",1,210,collections[1]),
                          ("wrong_parity",0,101,collections[0]),
                          ("between_spans",0,201,collections[0]),
                          ("beyond_endpoint",0,303,collections[0])):
        choice,miss=query(rd,q,src)
        need(choice is None and miss["key_untouched"],"negative selected a false exact address")
        negatives[name]=dict(miss,owner=rd,number=q)
    def bad_site(index,value,why):
        k=deepcopy(f)
        k["sites"][0][index]=value
        return reject(lambda:prepare(k),why)
    negatives["wrong_survey_side"]=bad_site(5,[1000,49992],"no corroborated approached storage side")
    negatives["wrong_survey_owner"]=bad_site(1,1,"survey RD disagrees with exact physical S7 owner")
    negatives["unsupported_suffix"]=bad_site(4,"100A","suffix, leading zero or unsupported numeric address")
    z=deepcopy(f)
    z["sites"].pop(1)
    negatives["range_hole"]=reject(lambda:prepare(z),"implicit address interpolated without survey")
    # Not written: controlled unsupported policy. Opposite parity selectors
    # appear unique to the chooser yet stock positioning reads slot 0 anyway.
    z=deepcopy(f)
    z["roads"][0]["modes"][1]=1
    for site,q in zip((s for s in z["sites"] if s[2:4]==[0,1]),range(101,114,2),strict=True):
        site[4]=str(q)
    reason=reject(lambda:prepare(z),"ambiguous stock position against surveyed approach")
    _,_,badspans,badsites=prepare(z,permit_position_mismatch=True)
    bad=encode(layout,n,base,roads,badspans)
    wanted=next(x for x in badsites if x["edge"]==0 and x["side"]==1 and x["number"]==103)
    b,recs,_=layout.native_collect(m,bad,0,0,a)
    c,cd=a.candidate_choice(m,b,recs,103)
    need(c is not None and c[1:]==(0,1) and cd["eligible_candidate_sides"]==1,"negative lost exact odd match")
    cls,quant=a.quantizer(m,b,recs,c,103,True)
    xy_bad,off_bad,_=native_position(F,typed,0,cls)
    need(quant["native_first_numeric_interval_side"]==0 and xy_bad!=wanted["xy"] and off_bad!=wanted["offset"],
         "causal stock wrong-position control did not discriminate")
    negatives["overlap_despite_disjoint_parity"]={
        "rejection":reason,"fixture_mutation":"e0 slot 1 odd ascending 101..113; joins unchanged",
        "stock_selected_physical_S5":c[1],"stock_selected_slot":c[2],"stock_position_interval_slot":0,
        "tested_number":103,"surveyed_xy":wanted["xy"],"surveyed_offset":wanted["offset"],
        "actual_stock_xy":xy_bad,"actual_stock_offset":off_bad,
        "negative_parcel_sha256_not_written":digest(bad)}
    h26=layout.hold(held) if held is not None else None
    p=layout.Parcel.read(authored)
    receipt={
        "schema":SCHEMA,"base":BASE,"scope":"synthetic non-drivable decoded parcel",
        "fixture_sha256":FIXTURE_SHA,"frozen_layout_sha256":LAYOUT_SHA,
        "synthetic_authored":True,"s8_rows":p.idx[8][1],"s9_rows":p.idx[9][1],
        "s5_rows":p.idx[5][1],"s7_rows":p.idx[7][1],"stock_positives_count":len(positive),
        "stock_negatives_count":6,"validation_negatives_count":5,"stock_positives":positive,"negatives":negatives,
        "ranges":[[e,rd,source_forward,[list(x) for x in spans[e]]] for e,(_,_,_,rd,_,source_forward) in enumerate(roads)],
        "baseline_decoded_sha256":digest(base),"authored_decoded_sha256":digest(authored),
        "section_sha256":{str(i):digest(s) for i,s in enumerate(p.sections)},
        "collector":[[rd,collections[rd][2],old[rd][2]] for rd in owners],
        "held_h26":h26,"live_address_search":False,"production_resources_emitted":0,
        "route":False,"system_open":False,"iso":False,"accepted_gates":[]}
    return base,authored,layout.pretty(receipt)


def private_write(out, files):
    need(out.name.endswith(".NON_DRIVABLE.s8") and out.parent.is_dir() and
         not out.exists() and not out.is_symlink(),"output must be a fresh .NON_DRIVABLE.s8 directory")
    out.mkdir(mode=0o700)
    try:
        for name,data in files.items():
            with os.fdopen(os.open(out/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),"wb") as f:
                f.write(data)
        need(all((out/n).read_bytes()==b for n,b in files.items()),"private output readback differs")
    except BaseException:
        for name in files:
            (out/name).unlink(missing_ok=True)
        out.rmdir()
        raise


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True)
    p.add_argument("--modules",type=Path,required=True)
    p.add_argument("--held",type=Path)
    p.add_argument("--private-output",type=Path)
    args=p.parse_args()
    try:
        subprocess.run(["git","--no-replace-objects","-C",str(args.repo),
                        "merge-base","--is-ancestor",BASE,"HEAD"],check=True)
        base,authored,receipt=run(args.repo,args.modules,args.held)
        if args.private_output:
            private_write(args.private_output,{"BASELINE.raw":base,"AUTHORED.raw":authored,"RECEIPT.json":receipt})
    except (ValueError,OSError,subprocess.CalledProcessError) as e:
        p.exit(2,f"refused: {e}\n")
    sys.stdout.buffer.write(receipt)


if __name__=="__main__":
    main()
