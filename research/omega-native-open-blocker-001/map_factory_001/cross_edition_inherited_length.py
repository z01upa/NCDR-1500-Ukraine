#!/usr/bin/env python3
"""Search inherited lengths with genuinely different shape encodings in two editions."""
import argparse, collections, hashlib, json, math, struct
from heldout_uk import Image, MEDIA, RAD, parcel

A=6378137.0*RAD/(1200/3937)
B=6356752.3*RAD/(1200/3937)
def metric(path):
    return sum(math.floor(math.hypot((x1-x0)*A*math.cos(((y0+y1)//2)*RAD),(y1-y0)*B)+.5)
               for (x0,y0),(x1,y1) in zip(path,path[1:]))
def hash_path(path):
    return hashlib.sha256(b"".join(struct.pack("<ii",*pt) for pt in path)).hexdigest()
def subset(a,b):
    i=0
    for p in b:
        if i<len(a) and a[i]==p:i+=1
    return i==len(a)
def canon(path):
    return path if path[0]<path[-1] else path[::-1]

def scan(a,b):
    left=collections.defaultdict(list);counts=collections.Counter();w={}
    for p in range(len(a.rows)):
        for e,f,o,L,g,u,v in parcel(a,p):
            counts["BNL"]+=1
            if g[0]==g[-1]:continue
            r=metric(g)
            if r==L:continue
            s=canon(g)
            left[s[0],s[-1],f&~0xb000,o,L].append((p,e,L,s,r))
    for p in range(len(b.rows)):
        for e,f,o,L,g,u,v in parcel(b,p):
            counts["SC"]+=1
            if g[0]==g[-1]:continue
            s=canon(g)
            for ap,ae,_,alt,ar in left.get((s[0],s[-1],f&~0xb000,o,L),()):
                counts["same_typed_endpoints_and_word_pairs"]+=1
                if s==alt:
                    counts["also_same_shape"]+=1
                    continue
                counts["different_shape"]+=1
                br=metric(s); sub_first=subset(alt,s); sub_second=subset(s,alt)
                if sub_first or sub_second:counts["one_shape_is_true_coordinate_subsequence_of_other"]+=1
                if br==L:counts["SC_alternate_shape_exact_when_BNL_not"]+=1
                case=(("subsequence" if sub_first or sub_second else "non_subsequence")+
                      ("_SC_exact" if br==L else "_SC_inexact"))
                proof=dict(BNL=dict(parcel=ap,S5=ae,vertices=len(alt),model=ar,sha256=hash_path(alt)),
                           SC=dict(parcel=p,S5=e,vertices=len(s),model=br,sha256=hash_path(s)),
                           type_flags_ignoring_storage_bits=f&~0xb000,length=L,delta=br-ar,
                           BNL_shape_subsequence_of_SC=sub_first,SC_shape_subsequence_of_BNL=sub_second)
                if case not in w or abs(w[case]["delta"])<abs(proof["delta"]):w[case]=proof
    return dict(scope="structural matching only, no asserted exact source identity",
                inputs=[[a.label,a.iso,a.member],[b.label,b.iso,b.member]],
                counts=dict(counts),witnesses=w)
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("bnl");p.add_argument("sc");args=p.parse_args()
    print(json.dumps(scan(Image(args.bnl,MEDIA["CD_7184"]),Image(args.sc,MEDIA["CD_7186"])),
                     indent=2,sort_keys=True))

