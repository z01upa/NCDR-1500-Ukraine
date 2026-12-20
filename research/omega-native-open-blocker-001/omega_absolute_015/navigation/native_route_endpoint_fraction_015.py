#!/usr/bin/env python3
"""Detached ordinary endpoint position quantizer with original S5 edge lengths.

No live provider or invented source address. The position on each qualified
length is intentionally controlled, not claimed from RouteCalculation.
"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess

from native_route_finalize_015 import BASE, NO_GO, GUARD, digest, load_prior, need, u32

QUANTIZER=(0x010726A2,0x010726CE)
QUANTIZER_STOP=0x010726CE
DIV_STUB=(0x00FF8838,0x00FF883E)
DIV_U32=(0x01FBF6EC,0x01FBF77E)
OUT=0x17808600
FILL=0xA4


def bucket(length, position):
    need(type(length) is type(position) is int and
         1 <= length <= 0xffff and 0 <= position <= length,
         "ordinary positive u16 S5 length and on-edge position required")
    return max(1,min(7, 1+(6*position + length//2)//length))


def examples(length):
    bucket(length,0)
    transitions=[(i*length-length//2+5)//6 for i in range(1,7)]
    need(len(set(transitions))==6 and all(0<q<=length for q in transitions),
         "segment too short to preserve six distinct thresholds")
    return sorted({0,length,length//2,*[p for q in transitions for p in (q-1,q)]})


def emitted(n,length,position):
    value=bucket(length,position)
    def setup(vm):
        vm.put(OUT-16,GUARD+bytes([FILL])*8+GUARD)
    _,vm,ev=n.leaf(b"", QUANTIZER, {"r5":length,"r6":position,"r10":OUT},0,
           stop=QUANTIZER_STOP,allowed=(DIV_STUB,DIV_U32),setup=setup,budget=230,
           watch=((OUT-16,OUT+8+16,"numeric endpoint descriptor"),))
    wanted=GUARD+bytes([FILL])*4+bytes([value])+bytes([FILL])*3+GUARD
    need(vm.read(OUT-16,len(wanted))==wanted and
         [(e["addr"],e["size"]) for e in ev if e["kind"]=="WRITE"]==[(OUT+4,1)],
         "stock bucket, address or byte span differs from independent oracle")
    return value,vm.steps


def run(repo, modules, original):
    sha=subprocess.check_output(["git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"],
                                text=True,timeout=30).strip()
    need(sha==BASE,"wrong exact OMEGA 014 base commit")
    j=load_prior(repo)
    prior=j.load_013(repo).load_012(repo).load_previous(repo)
    rt=prior.Runtime(repo,modules,original)
    n=rt.n
    need(u32(n.nav,0x010726F0-0xfd1000)==DIV_STUB[0] and
         u32(n.nav,0x00FF8840-0xfd1000)==0x010D7040 and
         u32(n.data,0x40)==DIV_U32[0],"wrong stock call-through to unsigned division")
    rows=[]
    for parcel,heads,edges,_before,_modes in j.FIXTURES:
        page=rt.page(parcel)
        j.verify_chain(page,heads,edges)
        for edge,role in [(edges[0],"first"),(edges[-1],"last")]:
            length=page.edges[edge][4]
            checks=[(p,*emitted(n,length,p)) for p in examples(length)]
            need({item[1] for item in checks}==set(range(1,8)),"missing stock endpoint bucket")
            no_round=sum(got!=1+6*p//length for p,got,_ in checks)
            need(no_round>0,"fixture cannot refute plain floor without half-length bias")
            rows.append({"original_parcel_sha256":digest(page.raw),"role":role,
                         "unmodified_S5_length":length,"cases":len(checks),
                         "whole_1_to_7_range_observed":True,
                         "plain_floor_counterexamples":no_round,
                         "outputs_sha256":digest(json.dumps(checks,separators=(",",":")).encode())})
    return {"schema":"omega015-stock-endpoint-fraction-component-v1","base_commit":BASE,
            "original":{"iso_sha256":rt.original_sha,"mp0_sha256":digest(rt.mp0)},
            "release":NO_GO,"new_full_release_criteria":[],"route_calculation_live":False,
            "route_finalization_complete":False,"endpoint_position_is_test_input_not_address":True,
            "contiguous_provider_to_quantizer_run":False,
            "original_S5_endpoints":rows,"cases":sum(x["cases"] for x in rows)}


def main():
    from argparse import ArgumentParser
    p=ArgumentParser(description=__doc__)
    for key in ("repo","modules","original"):
        p.add_argument("--"+key,type=Path,required=True)
    a=p.parse_args()
    try:
        print(json.dumps(run(a.repo,a.modules,a.original),sort_keys=True,indent=2))
    except (OSError,ValueError,KeyError,IndexError,subprocess.SubprocessError) as e:
        p.exit(2,f"OMEGA 015 FRACTION HOLD: {e}\n")


if __name__=="__main__":
    main()

