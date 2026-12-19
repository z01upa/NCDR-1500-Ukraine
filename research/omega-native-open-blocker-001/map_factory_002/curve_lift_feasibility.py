#!/usr/bin/env python3
"""Read-only, exact bounded hypothesis: can any congruent S10 shape explain its word?

The original S5 word is deliberately used as a verifier, never as a writing
target. Every allowed lift preserves exact endpoints, vertex order and count,
and each signed-16-bit XY delta modulo 65536. Read-only pinning/decoding from
curve_quant_bounds.py. Doesn't execute or change any stock consumer.
"""
import argparse
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import random
from curve_quant_bounds import disk, pointwise_metric

M = 65536
BANDS = (M//2, M)
LIMIT = 64
MAX_WORD = 1 << 23


def states(poly, width):
    p, q=poly[0],poly[-1]
    out=[(p,)]
    for g in poly[1:-1]:
        terms=[]
        for u, v, w in zip(p,q,g):
            lo,hi=min(u,v)-width,max(u,v)+width
            kmin=-((w-lo)//M);kmax=(hi-w)//M
            terms.append(sorted({w}|{w+k*M for k in range(kmin,kmax+1)}))
        nn=len(terms[0])*len(terms[1])
        if nn>LIMIT:
            return None
        out.append(tuple(product(*terms)))
    out.append((q,))
    return out


def classify(poly, stock, width):
    """Mark 0, 1 or >=2 exact paths with a finite, complete bitset DP."""
    P=states(poly,width)
    if not P or not 0<=stock<MAX_WORD:
        return dict(eligible_within_budget=False)
    mask=(2<<stock)-1
    hit=[1];many=[0]; shortest=[0]
    count_arcs=0
    for z,zz in zip(P,P[1:]):
        nxt=[]; nm=[]; ns=[]
        for w in zz:
            option=0; multi=0; min_cost=None
            for eq,x in enumerate(z):
                k=pointwise_metric((x,w),"integer_mid")
                best=shortest[eq]+k
                if min_cost is None or best<min_cost:
                    min_cost=best
                if k<=stock:
                    shifted=(hit[eq]<<k)&mask
                    multi|= (multi|((many[eq]<<k)&mask)|(option&shifted))
                    option|=shifted
                count_arcs+=1
            nxt.append(option);nm.append(multi);ns.append(min_cost)
        hit,many,shortest=nxt,nm,ns
    occurrences=2 if many[0]>>stock&1 else bool(hit[0]>>stock&1)
    near=hit[0].bit_length()-1
    return dict(eligible_within_budget=True,exact_paths_saturated=int(occurrences),
                highest_reachable_at_or_below_stock=near if near>=0 else None,
                shortest_rounded_length=shortest[0],tested_config_graph_arcs=count_arcs,
                largest_vertex_state_set=max(map(len,P)))


def validation():
    S=random.Random(2026)
    runs=states_audited=0
    for g in [[(50,4000000),(33040,4000001),(66000,4000000)],
              [(50,4000000),(33040,4039999),(66330,4039000),(99000,4040000)],
              [(50,4000000),(51,4000001),(50,4000000)]]:
        for width in BANDS:
            p=states(g,width)
            candidates=[pointwise_metric(f,"integer_mid") for f in product(*p)]
            states_audited+=len(candidates)
            target=set(candidates)
            target |= {max(0,x+S.randrange(-15,16)) for x in candidates}
            for t in sorted(target):
                r=classify(g,t,width)
                assert r["eligible_within_budget"]
                assert r["exact_paths_saturated"]==min(2,candidates.count(t))
                assert r["highest_reachable_at_or_below_stock"]==max((l for l in candidates if l<=t),default=None)
                assert r["shortest_rounded_length"]==min(candidates)
                runs+=1
    return dict(brute_targets=runs,brute_paths=states_audited,result="all agree")


def census(args):
    vol,n,read=disk(args.iso,args.base,args.reader)
    output=defaultdict(Counter)
    samples=defaultdict(list)
    seen=0;curved=0
    for p in range(0,n,args.stride):
        for e,flags,opaque,word,g,canon in read(p):
            seen+=1
            if len(g)<3:
                continue
            curved+=1
            d=tuple(zip(*((b[0]-a[0],b[1]-a[1]) for a,b in zip(g,g[1:]))))
            if not any(max(x)-min(x)>M for x in d):
                continue
            pred=pointwise_metric(g,"integer_mid")
            labels=("all_eligible","external" if flags&0x3000 else "local",
                    "baseline_matches" if pred==word else "baseline_mismatches")
            for band in BANDS:
                out=classify(g,word,band)
                n_test=out.get("exact_paths_saturated")
                for part in labels:
                    t=output[f"{band}:"+part]
                    t["records"]+=1
                    t["unknown_budget" if n_test is None else ("none","one","multiple")[n_test]]+=1
                if pred!=word and n_test==0:
                    v=out["shortest_rounded_length"]
                    bottom=out["highest_reachable_at_or_below_stock"]
                    st=samples[str(band)]
                    if len(st)<10:
                        st.append(dict(parcel=p,s5=e,n_vertices=len(g),flags_hex=f"{flags:04x}",
                           opaque_hex=f"{opaque:08x}",stock=word,raw=pred,shortest=v,best_below=bottom))
    return dict(scope="oracle-assisted bounded S10 congruence feasibility, no author writer",
                edition=vol,checked_parcels=len(range(0,n,args.stride)),parsed_physical_s5=seen,
                parsed_curved_s5=curved,summary=output,illustrative_failed_residuals=samples,
                exact_target_is_validation_only=True,selects_candidate_metric_to_write=False,release="NO_GO")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--check",action="store_true")
    p.add_argument("--iso",type=Path)
    p.add_argument("--base",type=Path)
    p.add_argument("--reader",type=Path)
    p.add_argument("--stride",type=int,default=1)
    a=p.parse_args()
    if not a.check and not (a.iso and a.base and a.reader and a.stride>=1):
        p.error("exact original, analysis base, reader and positive stride required")
    result=validation() if a.check else census(a)
    print(json.dumps(result,indent=2,sort_keys=True))


if __name__=="__main__":
    main()

