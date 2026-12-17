"""Run the address key gate on the same bbox-retained graph as the lab factory."""
import argparse
import json
from pathlib import Path
import sys

from retained_names import digest, preflight, unique

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("root",type=Path)
    p.add_argument("--source",type=Path,required=True)
    p.add_argument("--source-sha256",required=True)
    p.add_argument("--bbox",nargs=4,required=True)
    p.add_argument("--profile",choices=("uk","ascii"),required=True)
    p.add_argument("--overrides",type=Path)
    p.add_argument("--overrides-sha256")
    a=p.parse_args()
    root=a.root.resolve()
    sys.path[:0]=[str(root/q) for q in ("evidence/omega-atlas/factory","evidence/omega-kharkiv/compiler",
      "evidence/omega-rd-cty/coverage","evidence/omega-followup/ua-turns","evidence/omega-prometheus/real","")]
    from atlas_region import label, validate
    from osm_lab import derive
    if bool(a.overrides)!=bool(a.overrides_sha256): p.error("reviewed overrides require an explicit hash")
    raw=a.source.read_bytes()
    if digest(raw)!=a.source_sha256: p.error("source digest mismatch")
    approved={}
    if a.overrides:
        raw_approved=a.overrides.read_bytes()
        if digest(raw_approved)!=a.overrides_sha256: p.error("reviewed overrides digest mismatch")
        approved=json.loads(raw_approved,object_pairs_hook=unique)
    _,_,_,report=derive(raw,a.bbox)
    out=preflight(raw,report,approved,label,validate,a.profile)
    out.update(bbox=a.bbox,override_sha256=a.overrides_sha256,release="NO_GO",native_address_verified=False)
    print(json.dumps(out,sort_keys=True))
    return 2 if out["status"]=="BLOCKED" else 0

if __name__=="__main__":
    raise SystemExit(main())
