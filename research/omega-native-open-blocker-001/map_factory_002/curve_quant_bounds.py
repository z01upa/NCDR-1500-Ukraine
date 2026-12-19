#!/usr/bin/env python3
"""Conservative half/full grid-cell rounding-only exclusion audit for original MP0 S10.

Requires no original compiler or firmware. No map writes. Build the companion geometry
kernel first: g++ -std=c++17 -Wall -Wextra -Werror -O3 -fPIC -shared
curve_quant_bounds.cpp -o libcurve_quant_bounds.so
"""
import argparse
from collections import Counter, defaultdict
import ctypes as C
import hashlib
import json
import math
import os
from pathlib import Path
import random
import runpy
import sys

PIN = {
    "CD_7184": {
        "iso_sha256": "0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd",
        "mp0_name": "BNLZ.MP0",
        "mp0_sha256": "5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a",
        "parcels": 7766
    },
    "CD_7186": {
        "iso_sha256": "58859ac41d4668cc5bb93cbe007881f3ac2bc1a11177ce8f52648c0ce64a996c",
        "mp0_name": "SCZ.MP0",
        "mp0_sha256": "d80baf4f2227bd06d87f8815370b14f01562aa8e3bf491aa6db99cd0bfb4c97a",
        "parcels": 17697
    },
    "CD_7188": {
        "iso_sha256": "295d5c512eaba4dc8650abe24077bb3281fa0c15d7fd9ddb8f9d7ffa3d5263fb",
        "mp0_name": "UKZ.MP0",
        "mp0_sha256": "5af3e6d52e4125d99a3e01113a97764ab333418373db3eddc27a5eb77f72ebbf",
        "parcels": 11586
    }
}
HASHES = {
    "witness": "63174e10b182ef332abff5437722f5fb9e59f57ba7fdbe06171da08130abe3c5",
    "shape": "3a0bf3f626544096d1a2f0d68ce9bf362e8084828eca9f345e15e622e3286f8a",
    "reader": "773f658ae1a67368eee1cd91fae72dbc94fc57496b9d5e9623b0e13bfdbce90c",
}
RAD = math.pi / 18000000
A, B, FT = 6378137.0, 6356752.3, 3937 / 1200
RADIUS = (0.5, 1.0)


def need(ok, why):
    if not ok:
        raise ValueError(why)


def bound_file(path, h):
    need(hashlib.sha256(path.read_bytes()).hexdigest() == h, "unpinned reader " + str(path))
    return runpy.run_path(str(path))


class XY(C.Structure):
    _fields_ = [("x", C.c_int32), ("y", C.c_int32)]


class Bounds(C.Structure):
    _fields_ = [(k, C.c_uint32) for k in ("predicted", "lo_ind", "hi_ind", "lo_joint", "hi_joint")]


def load_kernel(path):
    f = C.CDLL(str(path.resolve())).curve_bounds
    f.argtypes = [C.c_uint32,C.POINTER(XY),C.POINTER(C.c_uint32),C.POINTER(C.c_uint32),
                  C.POINTER(Bounds),C.POINTER(Bounds),C.c_int]
    f.restype = C.c_int
    return f


def invoke(f, g, stock, *, all_bounds=False):
    pts = [XY(x,y) for poly in g for x,y in poly]
    o = [0]
    for poly in g:
        o.append(o[-1]+len(poly))
    n = len(g)
    a,b=(Bounds*n)(),(Bounds*n)()
    rc = f(n,(XY*len(pts))(*pts),(C.c_uint32*(n+1))(*o),(C.c_uint32*n)(*stock),
           a,b,int(all_bounds))
    need(rc == 0, f"out-of-domain geometry or invalid bounds: {rc}")
    return a,b


def pointwise_metric(poly, method):
    ans=0
    for (x0,y0),(x1,y1) in zip(poly,poly[1:]):
        y=(y0+y1)/2
        if method=="integer_mid":
            y=math.floor(y)
        ans+=math.floor(math.hypot((x1-x0)*math.cos(y*RAD)*A,(y1-y0)*B)*RAD*FT+0.5)
    return ans


def selftest(lib):
    rng=random.Random(1500002)
    f=load_kernel(lib)
    controls=[
        [(230000,5200000),(230010,5200001),(230020,5200002),(230030,5200003)],
        [(230000,5200000),(230010,5200005),(230000,5200000)],
        [(230000,5200000),(230000,5200000),(230010,5200000)],
        [(230000,5200000),(262000,5200100),(297000,5200200),(70000,5200300)],
    ]
    for _ in range(85):
        g=[(rng.randint(10000,900000),rng.randint(1000000,8000000))]
        for _ in range(rng.randint(2,8)):
            x,y=g[-1]; span = rng.choice((3,33,330,33000,330000))
            x+=rng.randint(-span,span)
            y+=rng.randint(-span,span)
            g.append((x,max(100,y)))
        controls.append(g)
    z=invoke(f,controls,[0]*len(controls),all_bounds=True)
    trials=0
    tightened=0
    for i,g in enumerate(controls):
        need(z[0][i].predicted==pointwise_metric(g,"integer_mid"),"scalar model differs")
        for r,res in zip(RADIUS,[z[0][i],z[1][i]]):
            need(res.lo_ind<=res.lo_joint<=res.predicted<=res.hi_joint<=res.hi_ind,
                 "joint bound outside independent bound")
            tightened += res.lo_ind<res.lo_joint or res.hi_joint<res.hi_ind
            # Independent authored perturbations of a shared vertex in
            # both adjacent chords, including all-corners short controls.
            if len(g)<=4:
                from itertools import product
                corners=tuple(product((-r,r),repeat=2))
                authored=(tuple((x+px,y+py) for (x,y),(px,py) in zip(g,h))
                          for h in product(corners,repeat=len(g)))
            else:
                authored=()
            random_paths=(tuple((x+rng.uniform(-r,r),y+rng.uniform(-r,r)) for x,y in g)
                          for _ in range(125))
            from itertools import chain
            for pts in chain(authored,random_paths):
                for meth in ("integer_mid","real_mid"):
                    value=pointwise_metric(pts,meth)
                    need(res.lo_joint<=value<=res.hi_joint,"test escaped conservative bound")
                    trials+=1
    need(tightened>100,"no independent/coupled discrimination")
    return dict(authored_polylines=len(controls),shared_vertex_quantized_perturbations=trials,
                tested_midpoint_policies=["integer_mid","real_mid"],
                joint_tightening_controls=tightened,status="ok")


def disk(iso,base,reader):
    w=bound_file(base/"genesis_001/physical_witness.py",HASHES["witness"])
    sub=bound_file(base/"genesis_003/map_factory_length.py",HASHES["shape"])["sub"]
    s0=bound_file(reader,HASHES["reader"])["s0"]
    StockISO,ROW,dual,record,unpack = [w[k] for k in ("StockISO","ROW","dual","record","decode_parcel")]
    with iso.open("rb") as f:
        d=StockISO.__new__(StockISO);d.fd=f.fileno();d.length=os.fstat(d.fd).st_size
        h=hashlib.file_digest(f,"sha256").hexdigest()
        raw=d.read(16*2048,2048)
        vol=raw[40:72].rstrip(b" ").decode("ascii").upper()
        need(vol in PIN and PIN[vol]["iso_sha256"]==h,"ISO input does not match a pinned edition")
        need(raw[:7]==b"\x01CD001\x01" and dual(raw,128,2)==2048,"bad ISO directory")
        d.root=record(raw[156:156+raw[156]])
        names=d.entries(d.entries(d.root)["DB"])
        member=PIN[vol]["mp0_name"]
        m=d.file(names[member])
    need(hashlib.sha256(m).hexdigest()==PIN[vol]["mp0_sha256"],"bad exact MP0")
    n=PIN[vol]["parcels"]
    need(m[:13]==b"(*$SIEMENS&^)" and n==int.from_bytes(m[86:90],"little")
         and n==int.from_bytes(m[112:114],"little") and 114+ROW.size*n<len(m),"bad MP0 header")
    def parcel(p):
        *_,off,raw,nstored=ROW.unpack_from(m,114+p*ROW.size)
        need(114+ROW.size*n<=off<off+nstored<=len(m),"bad MP0 extent")
        _,page=unpack(m[off:off+nstored],raw)
        return sub(page,p,s0)
    return vol, n, parcel


class Census:
    def __init__(self):
        self.metrics=defaultdict(Counter)
        self.extremes=defaultdict(dict)

    def add(self, label, count=None, fields_stats=None):
        m=self.metrics[label]
        if count is not None:
            m["curved_records"]+=count
        if fields_stats is not None:
            m.update(fields_stats)

    def record(self, labels, p, row, a, b):
        e,flag,opaque,word,g,canon=row
        gap=a.predicted-word
        status=Counter(curved_records=1)
        if not gap:
            status["exact"]=1
            for k in labels: self.add(k,fields_stats=status)
            return
        status["baseline_above" if gap>0 else "baseline_below"]=1
        status["baseline_error_at_most_one"]=int(abs(gap)<=1)
        threshold={}
        for r,res in zip(("half","full"),(a,b)):
            for kind in ("ind","joint"):
                lo,hi=(getattr(res,side+"_"+kind) for side in ("lo","hi"))
                if word<lo:
                    status[r+"_"+kind+"_excludes_below"]=1
                elif word>hi:
                    status[r+"_"+kind+"_excludes_above"]=1
                else:
                    status[r+"_"+kind+"_not_excluded"]=1
                if kind=="joint":
                    threshold[r]=(lo,hi)
            if res.lo_ind<=word<=res.hi_ind:
                if word<res.lo_joint or word>res.hi_joint:
                    status[r+"_joint_only_excludes"]=1
        for k in labels: self.add(k,fields_stats=status)
        selected=dict(parcel=p,s5=e,stored_word=word,unadjusted_model=a.predicted,vertices=len(g),
                      range_when_half_cell=threshold["half"],range_when_full_cell=threshold["full"],
                      opaque_hex=f"{opaque:08x}",flags_hex=f"{flag:04x}")
        arrange={"max_baseline_error":abs(gap)}
        lf,hf=threshold["full"]
        if word<lf:
            arrange["largest_full_cell_below"]=lf-word
        if word>hf:
            arrange["largest_full_cell_above"]=word-hf
        if status["full_joint_only_excludes"]:
            arrange["largest_full_cell_shared_vertex_discriminator"]=max(lf-word,word-hf)
        elif status["half_joint_only_excludes"]:
            ll,hh=threshold["half"]
            arrange["largest_half_cell_shared_vertex_discriminator"]=max(ll-word,word-hh)
        for k,distance in arrange.items():
            for name in labels:
                a=self.extremes[name]
                if k not in a or a[k][0]<distance:
                    a[k]=(distance,selected)

    def fmt(self):
        ans=dict(sorted((k,dict(v)) for k,v in self.metrics.items()))
        for g,row in ans.items():
            nm=row["curved_records"]-row.get("exact",0)
            for r in ("half","full"):
                for k in ("ind","joint"):
                    total=sum(row.get(r+"_"+k+"_"+x,0) for x in
                              ("excludes_above","excludes_below","not_excluded"))
                    need(total==nm,"strict mismatch classifications do not add up")
        return ans,{k:{g:{"distance":d,**rec} for g,(d,rec) in v.items()} for k,v in self.extremes.items()}


def census(args):
    f=load_kernel(args.kernel)
    vol,n,parcel=disk(args.iso,args.base,args.reader)
    seen=0
    tests=Census()
    for p in range(0,n,args.stride):
        g=[]; rows=[]; words=[]
        for row in parcel(p):
            seen+=1
            if len(row[4])>2:
                rows.append(row); words.append(row[3]); g.append(row[4])
        a,b=invoke(f,g,words)
        for i,row in enumerate(rows):
            e,flag,opaque,word,g,canon=row
            q=["all","external_endpoint" if flag&0x3000 else "local_endpoints",
               "one_interior" if len(g)==3 else "multi_interior",f"low_nibble_{flag&15:02d}"]
            if g[0]==g[-1]:q.append("equal_endpoints")
            # Same observable span partition used in prior lift lab: label
            # only, not a proof that a raw-geometry discrepancy wrapped.
            d=tuple(zip(*((b[0]-a[0],b[1]-a[1]) for a,b in zip(g,g[1:]))))
            lift_span = any(max(x)-min(x)>65536 for x in d)
            q.append("lift_span_gt_65536" if lift_span else "no_lift_span_gt_65536")
            tests.record(q,p,row,a[i],b[i])
    metrics,witnesses=tests.fmt()
    digest=hashlib.sha256(json.dumps(metrics,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    return dict(volume=vol,source_pin=PIN[vol],scope="read-only shared-vertex coordinate perturbation bound",
                full_edition=args.stride==1, stride=args.stride, parsed_physical_s5=seen,
                checked_parcels=len(range(0,n,args.stride)), metrics=metrics, bounds_sha256=digest,
                witnesses={l:witnesses[l] for l in ("all","local_endpoints","external_endpoint","one_interior",
                        "multi_interior","no_lift_span_gt_65536","lift_span_gt_65536","equal_endpoints")
                           if l in witnesses},
                test_position_boxes_in_degrees="per axis +/- 0.5 or 1 times 1e-5 degree",
                excludes_only_same_vertex_count_order_under_model=True,
                selects_candidate_metric_to_write=False, release="NO_GO")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel",type=Path,default=Path(__file__).resolve().parent/"libcurve_quant_bounds.so")
    p.add_argument("--check",action="store_true")
    p.add_argument("--iso",type=Path)
    p.add_argument("--reader",type=Path)
    p.add_argument("--base",type=Path)
    p.add_argument("--stride",type=int,default=1)
    a=p.parse_args()
    if a.check:
        out=selftest(a.kernel)
    else:
        need(a.iso and a.reader and a.base and a.stride>=1,"provide iso, reader, base, positive stride")
        out=census(a)
    print(json.dumps(out,indent=2,sort_keys=True))


if __name__=="__main__":
    main()

