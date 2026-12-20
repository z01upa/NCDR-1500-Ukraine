#!/usr/bin/env python3
"""Corroborate held MP0 spatial catalogue, metric and legacy pin independently."""
from argparse import ArgumentParser
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from itertools import product
import sys

from mp0_container_018 import (canonical, digest, library, open_profile, source_file,
                               HOLD, BASE17, MP0_NAME)
from mp0_read_018 import read_wire, need

OLD = {
    "spatial": ("research/omega-armageddon/factory/tools/NCDR223_PARCEL_TREE_VALIDATOR.py",
                "a15f78ed84e07004fb8e1307cedda370cba5d70626a1430da07c3a200bfbe1f9"),
    "metric": ("research/omega-native-open-blocker-001/map_factory_002/osm_metric_readback.py",
               "c366104da6a89f33528651ccfee2857dd3814f2ae09235559b1844dbc17145b1"),
}
H26_PIN = "d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"


def old_module(base17,role):
    relative,pin=OLD[role]
    path=base17/relative
    data=source_file(path,40_000)
    need(digest(data)==pin,"wrong previous independent "+role+" oracle")
    spec=spec_from_file_location("_omega018_"+role,path)
    mod=module_from_spec(spec)
    exec(compile(data,str(path),"exec"),vars(mod))
    return mod


def full_breakpoints(wire,old):
    boxes=[r.bounds for r in wire.rows]
    need(old.geometric(boxes,wire.root)==[], "historical independently proved spatial heap rejects MP0")
    axes=[]
    for k in (0,1):
        cut=sorted({t for r in boxes for t in (r[k],r[k+2])})
        probes={v+d for v in cut for d in (-1,0,1)}
        probes.update((a+b)//2 for a,b in zip(cut,cut[1:]))
        axes.append(sorted(probes))
    sampled=0
    all_results=[]
    for x,y in product(*axes):
        one=wire.lookup((x,y))
        two=tuple(sorted(old.traverse(boxes,(x,y),wire.root)[0]))
        brute=tuple(i for i,(a,b,c,d) in enumerate(boxes) if a<=x<=c and b<=y<=d)
        need(one==two==brute,"independent spatial traversal lost or duplicated an extent")
        all_results.append([x,y,list(brute)])
        sampled+=1
    return sampled,digest(canonical(all_results))


def corroborate(base17, paths, h26=None):
    base, rb=library(base17)
    old=old_module(base,"spatial")
    metric=old_module(base,"metric")
    proof=[]
    for p in paths:
        graph=open_profile(p,base17=base)
        wire=read_wire(source_file(p/MP0_NAME,1_000_000),rb.read_page)
        n,key=full_breakpoints(wire,old)
        for r in graph["owners"]:
            p0,p1=(q["typed_xyz"][:2] for q in r["ends"])
            need(metric.independent(p0,p1)==r["metric"],"65-digit independent S5 metric mismatch")
        a=graph["addresses"]
        proof.append(dict(layout=graph["layout"],source_sha256=graph["source_sha256"],
                          container_sha256=graph["container_sha256"],probe_count=n,probe_sha256=key,
                          metric_physical_matches=len(graph["owners"]),address_keys=[[x["claim"],x["s5_key"]] for x in a],
                          catalog_order=list(graph["catalog_order"]),oracle_agreement=True))
    proof.sort(key=lambda r:(r["source_sha256"],r["layout"]))
    legacy=None
    if h26 is not None:
        raw=source_file(h26,2_000_000)
        need(digest(raw)==H26_PIN,"wrong protected strict H26 artifact")
        try:
            read_wire(raw,rb.read_page)
        except ValueError:
            refused=True
        else:
            refused=False
        need(refused and digest(source_file(h26,2_000_000))==H26_PIN,
             "strict H26 must remain unchanged and a separate domain")
        legacy=dict(sha256=H26_PIN,bytes=len(raw),read_only=True,refused_as_new_held_profile=True)
    return dict(schema="omega018-mp0-independent-controls-v1",base_commit=BASE17,release=HOLD,
                OEM_execution=False,spatial_probes=sum(r["probe_count"] for r in proof),
                metric_physical_matches=sum(r["metric_physical_matches"] for r in proof),
                profiles=proof,strict_H26=legacy)


def main(argv=None):
    p=ArgumentParser(description=__doc__)
    p.add_argument("--base17",required=True,type=Path)
    p.add_argument("--strict-h26",type=Path)
    p.add_argument("profiles",nargs="+",type=Path)
    try:
        a=p.parse_args(argv)
        need(1<=len(a.profiles)<=4,"bounded control set")
        sys.stdout.buffer.write(canonical(corroborate(a.base17,a.profiles,a.strict_h26)))
        return 0
    except (OSError,ValueError,TypeError,AttributeError,IndexError,KeyError) as e:
        print("refused:",e,file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
