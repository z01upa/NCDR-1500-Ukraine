#!/usr/bin/env python3
"""Original-length arithmetic: do not reflect an already rounded 1..7 bin."""
from argparse import ArgumentParser
import json
from pathlib import Path
import struct
import subprocess

from native_route_endpoint_017 import (
    BASE, NO_GO, OLD, OLD_DIR, OLD_HASH, digest, need, pinned,
    position_run, scoped, stable, static_links,
)


def run(repo,modules,original):
    scoped(repo)
    old=pinned(repo/OLD_DIR/OLD,"_omega017_mirror_previous",OLD_HASH)
    prev=old.load_parent(repo)
    join=prev.load_prior(repo); idx=join.load_013(repo); fr=idx.load_012(repo)
    older=fr.load_previous(repo)
    rt=older.Runtime(repo,modules,original)
    static_links(rt.n)
    page=rt.page(old.PAGE)
    heads,edges=old.ROUTES["A"]
    join.verify_chain(page,heads,edges)
    length=page.edges[edges[2]][4]
    other=page.edges[edges[3]][4]
    need((length,other)==(136,213),"not the exact two unrelated ordinary length scalars")
    positions=(33,34,35,101,102,103)
    rows=[]
    for marker in (1,2):
        l0,l1=(other,length) if marker==1 else (length,other)
        forward_side=0 if marker==1 else 1
        key=page.p<<12|heads[2]
        for p in positions:
            f=position_run(rt.n,key,forward_side,marker,l0,l1,p)
            m=position_run(rt.n,key,1-forward_side,marker,l0,l1,p)
            tie=(12*p)%length==0 and (12*p)//length%2==1
            need(f[2]+m[2]==8+tie and (m[2]!=8-f[2])==tie,
                 "separate stock mirror and pre-rounding boundary mismatch")
            rows.append({"numerical_marker":marker,"direct_side":forward_side,
                         "caller_position":p,"unrounded_direct_position":f[1],
                         "unrounded_mirrored_position":m[1],"stock_direct_bucket":f[2],
                         "stock_mirrored_bucket":m[2],"invert_after_rounding_works":not tie,
                         "exact_half_between_bins":tie})
    need(len(rows)==12 and sum(not r["invert_after_rounding_works"] for r in rows)==4,
         "missing both sides of exact half-step control")
    return {"schema":"omega017-stock-pre-round-reflection-half-ties-v1","base_commit":BASE,
            "release":NO_GO,"gates_promoted":[],"native_SetDestination_or_RouteCalculation":False,
            "route_calculation_live":False,"route_finalization_complete":False,
            "original_BeNeLux_iso_sha256":rt.original_sha,"original_MP0_sha256":digest(rt.mp0),
            "original_page_sha256":digest(page.raw),"selected_original_length_scalar":length,
            "ordinary_stock_detached_invocations":2*len(rows),"half_step_failures_of_post_round_inversion":4,
            "non_tie_adjacent_controls":8,"rows":rows,"rows_sha256":digest(stable(rows)),
            "scope":"explicit arithmetic ABI inputs from original S5 scalar lengths; no provider result or acquired address"}


def main():
    p=ArgumentParser(description=__doc__)
    for key in ("repo","modules","original"):
        p.add_argument("--"+key,type=Path,required=True)
    a=p.parse_args()
    try:
        result=run(a.repo,a.modules,a.original)
    except (ValueError,OSError,KeyError,IndexError,struct.error,subprocess.SubprocessError) as e:
        p.exit(2,"OMEGA 017 NUMERIC MIRROR HOLD: "+str(e)+"\n")
    print(json.dumps(result,sort_keys=True,indent=2))


if __name__=="__main__":
    main()
