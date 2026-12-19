#!/usr/bin/env python3
"""Exact-coordinate cross-edition contradiction search, no coordinates exported."""
import argparse, collections, hashlib, json, math, struct
from heldout_uk import Image, MEDIA, RAD, parcel

B=(6378137*RAD/(1200/3937))*(1-1/298.257223563)
A=6378137*RAD/(1200/3937)

def predicted(points):
    return sum(math.floor(math.hypot((x1-x0)*A*math.cos(((y0+y1)//2)*RAD),(y1-y0)*B)+.5)
               for (x0,y0),(x1,y1) in zip(points,points[1:]))

def geometry_info(path):
    r=path[::-1]
    return (path,True) if path<=r else (r,False)

def rows(d):
    for p in range(len(d.rows)):
        for e,f,o,L,path,u,v in parcel(d,p):
            key,orientation=geometry_info(path)
            yield key,(p,e,f,o,L,orientation)

def push(index,key,row):
    index.setdefault(key,[]).append(row)

def comparison(a,b,verbose=False):
    first={};second={};f=collections.defaultdict(set); counts=collections.Counter()
    for key,v in rows(a):
        counts["left_rows"]+=1
        if predicted(key)!=v[4]:push(first,key,v);counts["left_residual_rows"]+=1
    def observe(key,x,y,pass_nm):
        ordered=x[5]==y[5]
        if x[4]==y[4]:
            counts[pass_nm+"_same_word_pair"]+=1
            return
        counts[pass_nm+"_different_word_pairs"]+=1
        f["different_word_any_orientation"].add(key)
        o="ordered_exact" if ordered else "reversed_exact"
        f[o].add(key)
        same_nonlocality=(x[2]&~0x3000)==(y[2]&~0x3000)
        same_opaque=x[3]==y[3]
        if same_nonlocality and same_opaque:
            f[o+"_same_flags_and_opaque"].add(key)
        if o not in out:
            h=hashlib.sha256(b"".join(struct.pack("<ii",*pt) for pt in key)).hexdigest()
            out[o]=dict(left=dict(parcel=x[0],S5=x[1],flags=x[2],length=x[4]),
                        right=dict(parcel=y[0],S5=y[1],flags=y[2],length=y[4]),
                        vertices=len(key),polyline_sha256=h,same_nonlocality_and_opaque=same_nonlocality and same_opaque)
    out={}
    for key,y in rows(b):
        counts["right_rows"]+=1
        for x in first.get(key,()):observe(key,x,y,"left_residual")
        if predicted(key)!=y[4]:push(second,key,y);counts["right_residual_rows"]+=1
    for key,x in rows(a):
        # A pair with different words cannot be exact for a deterministic
        # direction-invariant formula on both editions. First pass covered all
        # left residual pairs; second only needs left non-residual and matching right residuals.
        if key in second and not any(w[:2]==x[:2] for w in first.get(key,())):
            for y in second[key]:observe(key,x,y,"right_residual")
    return dict(scope="strict exact BNL/SC polyline comparison, no proof of source identity",
                original_left=[a.label,a.iso,a.member],original_right=[b.label,b.iso,b.member],
                counters=dict(counts),conflicting_geometry_counts={k:len(v) for k,v in f.items()},
                representative_exact_matches=out,
                selection="any different-word pair must have at least one residual against fixed direction-invariant scalar",
                author_complete=False,release="NO_GO")

if __name__=="__main__":
    a=argparse.ArgumentParser();a.add_argument("left");a.add_argument("right");q=a.parse_args()
    print(json.dumps(comparison(Image(q.left,MEDIA["CD_7184"]),Image(q.right,MEDIA["CD_7186"])),
                     sort_keys=True,indent=2))

