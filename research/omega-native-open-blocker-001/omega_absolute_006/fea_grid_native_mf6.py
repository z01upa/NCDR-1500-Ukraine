"""Observe the original stock viewport overlap/snap arithmetic on held grids."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import sys

from fea_native_tiles_mf6 import STAGE
from fea_cell_corpus_mf6 import IDS

EXPECTED = {
    "Kharkiv": "224b39c0088bb6b4c709cf42473ebe65d948d9d2bc237701d22849cc81a4aee4",
    "Pisochyn": "3676cf95b796e23e41e354efca51dc7d4b7405d5b52dcd3ce88f2d4f1dfde676",
}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ("repo","modules","held","isos"):
        p.add_argument("--"+arg,type=Path,required=True)
    a=p.parse_args()
    stages=a.repo/STAGE
    sys.path[:0]=[str(stages/x) for x in ("h14_factory","h14b_factory","h13_factory","h6_factory")]
    from taxonomy import from_iso,fea,as_reader,need
    from grid_contract import Grid,compare,stock_replay
    source=a.repo/"research/NCDR-224-Dnipro-Native-S0/tools/s4_field_291.py"
    replay=stock_replay(a.modules,source)
    cases={}
    for ident in ("7184",*EXPECTED):
        if ident in IDS:
            b=from_iso(ident,a.isos/f"CD_{ident}.iso")
        else:
            b=(a.held/(ident+".NON_DRIVABLE.fealab")).read_bytes()
            need(sha256(b).hexdigest()==EXPECTED[ident],"wrong exact held FEA")
        rows=[]
        for l,d in enumerate(fea(as_reader(b),len(b))["levels"]):
            c=compare(Grid(*d["bounds"],*d["pitch"],*d["grid"]), replay)
            compact=[{k:v for k,v in x.items() if k!="viewport"} for x in c]
            need(sum(x["candidate_count"]==0 for x in compact)==2,"negative overlap count")
            rows.append(dict(level=l,arithmetic_result_count=len(compact),strict_no_overlap=2,
                             enclosed_or_touching=9,selected_cell_indices=compact))
        cases[ident]=dict(fea_sha256=sha256(b).hexdigest(),cases=rows)
    print(json.dumps(dict(schema="mf006-grid-stock-arithmetic-on-frozen-FEA-v1",scopes=cases,
          stock_file_or_pixels=False,no_fake_response=True,release="BLOCKER 001 / NO_GO"),
          sort_keys=True))


if __name__=="__main__":
    main()
