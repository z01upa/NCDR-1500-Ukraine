"""Run staging negative controls on actual canonical H26 artifacts."""
from argparse import ArgumentParser
import json
from pathlib import Path
from stage_transaction import manifest, digest, need, stage

def run(h23, old_mp0, old_cross, work):
    z=h23.read_bytes()
    g=(work/"H26.NON_DRIVABLE.MP0.lab").read_bytes()
    c=(work/"FINAL-CROSSWALK.private.json").read_bytes()
    old=old_mp0.read_bytes()
    oc=old_cross.read_bytes()
    gc=(work/"refined/NEW-CROSSWALK.private.json").read_bytes()
    good=manifest(z,g,c,digest(g),digest(c))
    n="H26-LAB-MANIFEST.json"
    need(good[0][n]==(work/"TRANSACTION.json").read_bytes(),"positive manifest mismatch")
    trials={'old_mp0_new_crosswalk_even_when_repinned': (z,old,c,digest(old),digest(c)),
        'new_mp0_old_crosswalk_even_when_repinned': (z,g,oc,digest(g),digest(oc)),
        'new_mp0_pre_s7_geometry_crosswalk_even_when_repinned': (z,g,gc,digest(g),digest(gc)),
        'modified_archive': (z[:-1],g,c,digest(g),digest(c)),
        'wrong_expected_new_graph_pin': (z,g,c,digest(old),digest(c))}
    errors={}
    for k,v in sorted(trials.items()):
        try:
            manifest(*v)
        except ValueError as e:
            errors[k]=str(e)
        else:
            raise RuntimeError(f"{k} not rejected")
    try:
        stage(work/"disabled",good[0])
    except ValueError as e:
        errors["existing_output"]=str(e)
    else:
        raise RuntimeError("overwrite not rejected")
    return dict(schema="h26-stage-negatives-v1",release="NO_GO",rejected=errors,
                new_manifest_sha256=digest(good[0][n]))

if __name__=="__main__":
    p=ArgumentParser(description=__doc__)
    for k in ("h23","old_mp0","old_cross","work"):
        p.add_argument(k,type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.h23,a.old_mp0,a.old_cross,a.work),indent=2,sort_keys=True))
