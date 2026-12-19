"""Preserve the H26 and 010 author graphs as held: verify a native exclusion.

Exact pins only, never alter author or original MP0. No mapping by equal physical
key across revisions; independently chosen named witness in each exact revision.
"""
from argparse import ArgumentParser
import json
from pathlib import Path
import struct
import sys

from turn_filter_010 import (BASE, IMG, execute_groups, filehash, load, need, pinned,
                             static_binding, turn_runtime, w32)

MF005 = "d92c1926754e19997f424bc22fba564a755ae2d3a7c1282a618b0c40ab31cf13"
S10 = "b8746350761463d7892da5d7945e10cbc1738bb4f03a7bc5def061f7fe861a9c"
NA = "b56af6203885fe282171f9c0044379b384b4214bf77d1e1d5a5a597c5792171f"


def held_edition(j, native, na, data, is_s10):
    need(w32(data,86)==82, "unrecognized author parcel roster")
    controls={}
    matches = {}
    count=shaped=0
    for p in range(82):
        page=na.parcel(data,p)
        s4,edges=j.wire_rows(page)
        for f,d,*_ in edges:
            need(d >> 16 == 0xffff,"not the held all-mask physical writer profile")
            count+=1
            shaped+=bool(f & 0x8000)
        names,_=na.table(page,7)
        named={e:rd for e,tag,rd in struct.iter_unpack("<HBI",names) if tag==0}
        for n,arms in j.heads(s4,edges):
            if len(arms)<3 or {s for _,s in arms}!={0,1}:
                continue
            wires=[edges[e] for e,_ in arms]
            if any(u==v and not f&0x3000 or not 0<ln<=0x100000 or not native.tables[0][1][(f>>3)&15]
                   or ((f>>3)&15)==5 and (f&7)>4 for f,d,u,v,ln in wires):
                continue
            for kind, eligible in (
                ("S7_named", lambda e: e in named),
                ("with_S10", lambda e: bool(edges[e][0]&0x8000))):
                if kind in matches or not is_s10 and kind=="with_S10":
                    continue
                candidates=[i for i,(e,_) in enumerate(arms) if eligible(e)]
                if not candidates:
                    continue
                a=candidates[0]
                p0,n0,marks=controls.get((p,n),(page,arms,{}))
                marks[kind]=a
                controls[(p,n)]=p0,n0,marks
                matches[kind]={"parcel":p,"S4":n,"S5":arms[a][0],
                               "RD_ordinal_if_named":named.get(arms[a][0]),
                               "S10_on_arm":bool(edges[arms[a][0]][0]&0x8000)}

    need((count,shaped)==((112933,3157) if is_s10 else (116090,0)) and
         set(matches)==({"S7_named","with_S10"} if is_s10 else {"S7_named"}),
         f"unrecognized physical census or no bounded author control: {count}/{shaped}/{len(matches)}")
    facts,_=execute_groups(j,native,controls)
    for f in facts:
        cuts=f["anchors"]
        slots=f["wire_and_normalized_sides_count"]
        need(len(cuts)==slots and all(x["stock_exclusion_bits"]==(1<<slots)-1
                                      and x["stock_direction_loads"]==0 for x in cuts),
             "unchanged local stock branch does not exhibit the held all-mask outcome")
    return {"physical_S5":count,"physical_S5_with_both_mask_bytes_ff":count,
            "physical_S5_with_S10":shaped,"witnesses":matches,
            "projection_and_forward_mask":facts,
            "all_arms_excluded_for_all_tested_anchors":True,
            "mask_branch_short_circuits_direction_reads":True}


def run_author_hold(repo, modules, author_baseline, author_s10):
    j,native,*_=turn_runtime(repo,modules)
    static_binding(native)
    na=load(repo/"research/omega-native-open-blocker-001/h23_process/native_address.py",NA)
    before=pinned(author_baseline,MF005)
    after=pinned(author_s10,S10)
    return {"schema":"omega-absolute-010-two-exact-author-graphs-stock-turn-hold-v1",
            "base_commit":BASE,"H26_MF005_MP0_sha256":MF005,"new_010_S10_MP0_sha256":S10,
            "H26_MF005":held_edition(j,native,na,before,False),
            "new_010_S10":held_edition(j,native,na,after,True),
            "independent_witness_selection_per_MP0":True,
            "stable_identity_not_inferred_from_numerical_S4_or_S5":True,
            "blocking_scope":"local forward successor filter, not a live route rejection",
            "native_route":False,"native_access_or_restriction_writer":False,
            "release":"BLOCKER 001 / NO_GO"}


def main():
    import pypcode
    if sys.flags.optimize or sys.version_info[:2]!=(3,12) or pypcode.__version__!="3.3.3":
        raise SystemExit("Use Python 3.12 with PyPcode 3.3.3 without -O")
    p=ArgumentParser(description=__doc__)
    for name in ("repo","decoded","modules","author-baseline","author-s10"):
        p.add_argument("--"+name,required=True,type=Path)
    a=p.parse_args()
    need(filehash(a.decoded/"addressed_image.bin")==IMG,"wrong exact addressed ROM image")
    print(json.dumps(run_author_hold(a.repo,a.modules,a.author_baseline,a.author_s10),
                     sort_keys=True,indent=2))


if __name__=="__main__":
    main()
