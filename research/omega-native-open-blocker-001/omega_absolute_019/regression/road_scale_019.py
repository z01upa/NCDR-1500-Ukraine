"""Independent two-size MP0 compile/readback and frozen route-capacity differential."""
from hashlib import sha256
import json
from pathlib import Path
import sys

def main(base18, base17, base16):
    campaign=Path(__file__).resolve().parents[1]
    frozen=base18/"research/omega-native-open-blocker-001/omega_absolute_018"
    sys.path[:0]=[str(campaign/"road"),str(frozen/"road"),str(frozen/"navigation")]
    from profile_019 import make_region
    from mp0_container_018 import compile_profile, read_profile
    from fictional_route_018 import run
    rows=[]
    for n in (5,12):
        for variant in ("terrace","switchback"):
            osm,att,neutral,source=make_region(n,variant,base18=base18)
            layouts={}
            for side in ("A","B"):
                blob,binding,g=compile_profile(base17,base16,source,side)
                layouts[side]=read_profile(blob,binding,base17=base17)
            a,b=layouts.values()
            assert len(a["catalogue"])==len(b["catalogue"])==n
            assert a["metrics"]==b["metrics"] and a["source_coverage"]==b["source_coverage"]
            assert a["revision_sha256"]!=b["revision_sha256"]
            evidence={"frozen018_routes":"held_at_bounded_capacity","witnesses":None}
            try:
                q=run(a,b)
            except ValueError as exc:
                if str(exc)!="profile outside bounded fictional routing capacity":
                    raise
            else:
                assert q["independent_algorithms_agree"]
                evidence={"frozen018_routes":"independent_agreement","witnesses":{
                    k:len(v["witnesses"]) for k,v in q["layouts"].items()}}
            rows.append(dict(region=variant,parcels=n,osm_sha256=sha256(osm).hexdigest(),
                physical_s5=len(a["owners"]),logical_s5=len(a["metrics"]),s8=len(a["addresses"]),
                reciprocal_pairs=len(a["peers"])//2,containers={
                    k:r["container_sha256"] for k,r in layouts.items()},**evidence))
    assert any(r["witnesses"] is not None for r in rows)
    assert any(r["witnesses"] is None for r in rows)
    return dict(scope="fictional profiles only",rows=rows,live_oem=False,status="BLOCKER 001 / NO_GO")

if __name__=="__main__":
    if len(sys.argv)!=4:
        raise SystemExit("usage: road_scale_019.py REPO018 REPO017 REPO016")
    print(json.dumps(main(*(Path(a).resolve() for a in sys.argv[1:])),sort_keys=True,indent=2))
