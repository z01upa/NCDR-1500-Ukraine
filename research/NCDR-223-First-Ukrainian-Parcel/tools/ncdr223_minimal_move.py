#!/usr/bin/env python3
"""Keep donor interiors fixed and prove a minimal-move Dnipro placement in RAM."""
import argparse,json,struct,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools.NCDR223_PARCEL_TREE_BUILDER import Parcel,insert_keep_interior
from tools.NCDR223_PARCEL_TREE_VALIDATOR import audit,binary,traverse
from tools.PARCEL_PROVENANCE_VALIDATOR import *
from tools.ncdr223_replay import resource_window,KEY
from tools.ncdr222_replay import search
from tools.s4_field_291 import extract

def main():
    p=argparse.ArgumentParser()
    for n in ("euz","module-root","out"):p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    assert file_sha(a.euz)==EUZ
    hdr,raw,boxes=table(a.euz)
    rom=extract(a.module_root)
    geom=json.loads((a.out/"NCDR223_DNIPRO_RECTANGLE.json").read_text())
    box=tuple(geom["bbox"])
    old=[Parcel(str(i),r,struct.unpack_from("<IHH",raw,24*i+16)) for i,r in enumerate(boxes)]
    n,path,possible=insert_keep_interior(old,Parcel(KEY,box,None))
    new_rows=[e.rectangle for e in n]; data=binary(new_rows)
    win,w=resource_window(rom,hdr,new_rows)
    ids=audit(old,n,w,KEY)
    # Confirmation controls include both moved donor rectangles, not only Košice.
    queries={"Košice":DONOR,"Dnipro":DNIPRO,"Dnipro_SW":box[:2],
             "Dnipro_xmin_minus_1":(box[0]-1,DNIPRO[1])}
    for i in path[:-1]:
        r=boxes[i]
        queries["moved control "+str(i)]=((r[0]+r[2])//2,(r[1]+r[3])//2)
    trials={}
    for label,point in queries.items():
        t=search(rom,data,win,point)
        expected,visited=traverse(new_rows,point,w)
        assert expected==t["ordinals"] and sorted(expected)==[i for i,b in enumerate(new_rows) if contains(b,point)]
        assert t["actual_rectangle_ids"]==sorted(set(visited))
        if label=="Košice":assert expected==[1770]
        if label in ("Dnipro","Dnipro_SW"):
            assert expected==[ids[KEY]]
            assert any(e["value"]==ids[KEY] and e["pc"]=="0x03019C18" for e in t["ordinal_writes"])
        if label=="Dnipro_xmin_minus_1":assert not expected
        if label.startswith("moved control"):
            assert ids[label.split()[-1]] in expected
        trials[label]=t
    assert file_sha(a.euz)==EUZ
    (a.out/"NCDR223_MINIMAL_MOVE_PROVENANCE.json").write_text(json.dumps(dict(
       status="OEM_SH4_DNIPRO_PARCEL_FOUND",mode="HOST_PERTURBATION",
       new_ordinal=ids[KEY],donor_sha256=EUZ,input_geometry_sha256=geom["sha256"],
       remap=[dict(old=i,new=ids[str(i)],extent=list(old[i].extent)) for i in path[:-1]],
       eligible_leaves_for_Dnipro_with_fixed_interiors=possible, leaf_augmentation_path=path,
       optimality="Breadth-first traversal of all legal leaf relocations: shortest path with all original interior rows held fixed, not a global optimization allowing interior edits.",
       donor_ordinals_unchanged=sum(ids[str(i)]==i for i in range(len(old))),
       bbox16_sha256=sha(data),bbox_numbers_in_new_row=box,counts=dict(oem_calls=len(trials)),
       query_results=trials,not_claimed=["DNIPro extent or payload","external references survive this remap","live WinCE registration","routing"]),indent=2)+"\n")
if __name__=="__main__":main()
