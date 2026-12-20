#!/usr/bin/env python3
"""Independent replay of metrics, spatial lookups and provenance on new road cases."""
from argparse import ArgumentParser
from collections import Counter
from copy import deepcopy
import importlib
from pathlib import Path
import subprocess
import sys

from profile_019 import (BASE18,HOLD,TREE,TERRACE,canonical,compile_case,digest,
                         load_pinned,make_region,multisegment_control,project_region,require)


def independent(base18,base17,base16):
    _,mp=load_pinned(base18)
    root=Path(base18).resolve()
    relative=TREE/"mp0_controls_018.py"
    path=root/relative
    pin=subprocess.check_output(("git","--no-replace-objects","-C",str(root),"show",
                                 BASE18+":"+relative.as_posix()),timeout=12)
    require(path.is_file() and not path.is_symlink() and path.read_bytes()==pin,"old witness source mismatch")
    o=importlib.import_module("mp0_controls_018")
    require(Path(o.__file__).resolve()==path,"mixed independent oracle")
    base,rb=mp.library(base17)
    spatial=o.old_module(base,"spatial")
    metric=o.old_module(base,"metric")
    cases=[(f"{v}/{n}",make_region(n,v)) for n in (2,3,4,8,12,16) for v in TERRACE]
    cases.append(("multisegment/3",multisegment_control()))
    gathered=[]
    for name,(raw,decl,_,_) in cases:
        rec,pairs=compile_case(base18,base17,base16,raw,decl)
        for p in rec["outputs"]:
            data,_,decoded=pairs[p["layout"]]
            wire=o.read_wire(data,rb.read_page)
            n,look=o.full_breakpoints(wire,spatial)
            for a in decoded["owners"]:
                x,y=(b["typed_xyz"][:2] for b in a["ends"])
                require(metric.independent(x,y)==a["metric"],"independent metric disagrees")
            gathered.append(dict(case=name,spatial_probes=n,probe_sha256=look,
                              metric_comparisons=len(decoded["owners"]), **p))
        if name.startswith("multisegment"):
            for _,_,decoded in pairs.values():
                r=[x for x in decoded["source_coverage"] if x["record_id"]=="way/1102/4"]
                identities=sorted(tuple(x["source_occurrence"]) for x in decoded["owners"]
                                  if x["source_occurrence"][0]==1102)
                require(identities==[(1102,4,0),(1102,4,1)] and len(r)==1 and
                        r[0]["binding"] is None and not r[0]["status"].endswith("-projected"),
                        "multi-segment direction leaked or exact ordered identities lost")
    raw, decl, before, src = make_region(3,"terrace")
    amended=deepcopy(decl)
    amended["address_claims"][0]["number"]=22
    after, src2 = project_region(raw,amended)
    a,ma,ra=mp.compile_profile(base17,base16,src,"A")
    b,mb,rb=mp.compile_profile(base17,base16,src2,"A")
    amend_result=dict(before_sha256=digest(a),after_sha256=digest(b),
                      geometry_unchanged=ra["geometry_sha256"]==rb["geometry_sha256"],
                      identical_physical_keys=all(x["s5_key"]==y["s5_key"] for x,y in
                                                  zip(ra["addresses"],rb["addresses"],strict=True)),
                      identical_catalog=ra["catalog_order"]==rb["catalog_order"],
                      edition_changed=ma["edition_sha256"]!=mb["edition_sha256"],
                      logical_source_identity_changed=before["logical_source_sha256"]!=after["logical_source_sha256"])
    require(all(v is True for k,v in amend_result.items() if not k.endswith("sha256")),
            "address-only edit reused stale edition or changed geometry")
    return dict(schema="omega019-independent-spatial-metric-replay-v1",status=HOLD,
                cases=len(cases),physical_layouts=len(gathered),
                spatial_triplets=sum(x["spatial_probes"] for x in gathered),
                metric_physical=sum(x["metric_comparisons"] for x in gathered),
                max_parcels=max(len(x["catalog"]) for x in gathered),max_S5=max(x["physical"] for x in gathered),
                via_way_held=True,multi_segment_direction_held=True,address_amendment=amend_result,
                complete_cases=gathered,native_verified=False,real_MP0_created=False)


def main():
    p=ArgumentParser(description=__doc__)
    for name in ("base18","base17","base16"):
        p.add_argument("--"+name,required=True,type=Path)
    a=p.parse_args()
    sys.stdout.buffer.write(canonical(independent(a.base18,a.base17,a.base16)))


if __name__=="__main__":
    main()
