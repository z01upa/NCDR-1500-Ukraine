"""Emit non-drivable *synthetic* MP0s to a new private directory; produce aggregate certification."""
import argparse
import importlib.util
import json
import resource
import sys
import time
from pathlib import Path
from scale_021 import *

def oracle(base,rel,pin):
    path=Path(base)/rel
    raw=path.read_bytes(); require(digest(raw)==pin,"independent oracle drift")
    spec=importlib.util.spec_from_file_location("_road021_"+path.stem,path)
    o=importlib.util.module_from_spec(spec)
    exec(compile(raw,str(path),"exec"),o.__dict__)
    return o

def run(base,out):
    require(out.name.endswith(".NON_DRIVABLE") and not out.exists() and not out.parent.is_symlink(),"fresh, explicitly held directory required")
    out.mkdir(mode=0o700)
    pm=modules(base)
    oracle1=oracle(base,ROOT/"map_factory_002/osm_metric_readback.py",
      "c366104da6a89f33528651ccfee2857dd3814f2ae09235559b1844dbc17145b1")
    geom=oracle(base,"research/omega-armageddon/factory/tools/NCDR223_PARCEL_TREE_VALIDATOR.py",
      "a15f78ed84e07004fb8e1307cedda370cba5d70626a1430da07c3a200bfbe1f9")
    old=(Path(base)/ROOT/"omega_absolute_019/road/ROAD-SCALE-019.json").read_bytes()
    require(digest(old)=="8150d8e6a2c644a15c7aa331697faa9ef01f3b2a87e89e99bb0e8a11fc545192","foreign historical receipt")
    pins={(p["variant"],p["parcels"],r["layout"]):r["container_sha256"] for p in json.loads(old)["profiles"] for r in p["outputs"]}
    proofs=[];bench=[]
    for v in ("terrace","switchback"):
        for n in (2,3,4,12,32,64,96):
            for layout in ("A","B"):
                t=time.monotonic()
                blob,manifest,road=build(base,n,layout,v)
                elapsed=time.monotonic()-t
                s=f"{v}-{n}-{layout}"
                (out/(s+".NON_DRIVABLE.mp0lab")).write_bytes(blob)
                (out/(s+".binding.json")).write_bytes(canonical(manifest))
                other=read(base,blob,json.loads(canonical(manifest)),expected_edition=road["edition_sha256"])
                require(other==road,"persisted binding readback differs")
                wire=pm.wire.read_wire(blob,pm.r17.read_page)
                spatial=0;boxes=[row.bounds for row in wire.rows]
                require(not geom.geometric(boxes,wire.root),"independent parcel bounds/heap mismatch")
                probes=set()
                for a,b,c,d in boxes:
                    for x in (a-1,a,(a+c)//2,c,c+1):
                        for y in (b-1,b,(b+d)//2,d,d+1):probes.add((x,y))
                for p in sorted(probes):
                    naive=tuple(i for i,(a,b,c,d) in enumerate(boxes) if a<=p[0]<=c and b<=p[1]<=d)
                    require(wire.lookup(p)==naive==tuple(sorted(geom.traverse(boxes,p,wire.root)[0])),
                        "catalogue lookup mismatch")
                    spatial+=1
                for x in road["owners"]:
                    a,b=[end["typed_xyz"][:2] for end in x["ends"]]
                    require(x["metric"]==oracle1.independent(a,b),"independent Decimal metric mismatch")
                if (v,n,layout) in pins:require(digest(blob)==pins[v,n,layout],"legacy byte regression")
                _,_,model,_=provenance(base,n,v)
                proof=pm.p19.witness_layout(road,model)
                proofs.append(dict(profile=s,parcels=n,layout=layout,variant=v,
                    blob_sha256=digest(blob),binding_sha256=digest(canonical(manifest)),
                    distinct_spatial_probes=spatial,decimal_metric_checks=len(road["owners"]),
                    logical_edges=proof["logical"],physical_S5=proof["physical"],physical_S7=proof["physical"],
                    explicit_S8=proof["exact_S8"],reciprocal_pairs=proof["seams"],semantics_sha256=proof["semantic_sha256"],
                    edition=proof["edition_sha256"],source_policy_holds=proof["held"],
                    local_excluded_transitions=proof["decoded_denied"],direction_vetoes=proof["decoded_direction_veto"],
                    mp0_bytes=len(blob),catalogue=True,typed_levels_separated=True,legacy_wire_match=(True if n<=16 else None)))
                bench.append(dict(profile=s,compile_s=round(elapsed,4),process_high_water_KiB=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss))
            require(proofs[-2]["semantics_sha256"]==proofs[-1]["semantics_sha256"] and
                    proofs[-2]["edition"]!=proofs[-1]["edition"],"layouts not physically distinct or semantically mismatched")
    return dict(schema="o21-synthetic-mp0-scale",status=HOLD,layouts=len(proofs),native=False,held=proofs),bench
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline",type=Path);p.add_argument("out",type=Path)
    p.add_argument("--bench",type=argparse.FileType("x"))
    a=p.parse_args();proof,bench=run(a.baseline,a.out)
    if a.bench:json.dump(bench,a.bench,sort_keys=True,indent=2);a.bench.write("\n")
    print(json.dumps(proof,sort_keys=True,indent=2))
