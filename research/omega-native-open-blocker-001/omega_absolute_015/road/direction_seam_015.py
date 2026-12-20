#!/usr/bin/env python3
"""Separate marker-only author seam veto test; no public map, provider or permission."""
from argparse import ArgumentParser
from collections import Counter
from pathlib import Path
import struct
import sys

import author_seam_015 as a

CASES=("A","B")


def remove_marker(panes, binding, barred_departure):
    """Monotone directional veto only on both copies of fictional BLUE."""
    a.need(barred_departure in CASES, "unknown fictional direction")
    b=next(x for x in binding["reciprocals"] if x["label"]=="BLUE")
    source=b[barred_departure]
    bit = 0x100 << (1-source["local_side"])
    changed={}
    for part in a.PARTS:
        pane=panes[part]
        e=b[part]["edge"]
        at=a.DIR.unpack_from(pane.raw)[10]+14*e
        old=struct.unpack_from("<H",pane.raw,at)[0]
        a.need(old&0x300==0x300,"untested baseline direction marker")
        raw=pane.raw[:at]+struct.pack("<H",old & ~bit)+pane.raw[at+2:]
        # Ownership, mask bytes, geometry and lengths are not adjusted.
        after=a.read_body(raw, require_both=False)
        a.need(sum(x!=y for x,y in zip(raw,pane.raw,strict=True))==1 and
               (old^after.s5[e][0])==bit and after.s5[e][1:]==pane.s5[e][1:]
               and all(x==y for i,(x,y) in enumerate(zip(pane.s5,after.s5,strict=True)) if i!=e)
               and after.nodes==pane.nodes and after.ext==pane.ext and after.s4==pane.s4,
               "unexpected owner, metric or local mask changes")
        changed[part]=after
    expect=a.reciprocal(panes["A"],panes["B"])
    a.need(a.reciprocal(changed["A"],changed["B"])==expect,"consistent duplicated marker lost the pair")
    try:
        a.reciprocal(changed["A"],panes["B"])
    except ValueError as e:
        a.need("reciprocal" in str(e),"unilateral negative failed at the wrong boundary")
    else:
        raise ValueError("unilateral marker mismatch unexpectedly paired")
    return changed,bit


def native_masks(model,bundles,panes,rt,succ,delta):
    rt.norms.clear()
    rt.outputs.clear()
    tags=lambda q:tuple((x,y,z&0xffff) for x,y,z in q)
    pgs={}
    names={}
    stats=Counter()
    truth=({}, {})
    for part in a.PARTS:
        p=panes[part]
        _, w=rt.j.wire_rows(p.raw)
        pgs[part]=succ.Page(model.pals[part],p.raw,p.s4,w,tags(p.nodes),tags(p.ext))
        names[part]=bundles[part][1:]
    peers=a.reciprocal(panes["A"],panes["B"])
    maps={"A":peers,"B":{v:k for k,v in peers.items()}}
    for part in a.PARTS:
        p,pg=panes[part],pgs[part]
        ns,es=names[part]
        other="B" if part=="A" else "A"
        for h, arms in pg.heads.items():
            primary,secondary,orientation,_,_=rt.fetch(pg,h,a.NATIVE_MODE)
            terms=delta.terms(pg,h)
            fw,rw,_=delta.numeric_rows(terms)
            for i,(e,s) in enumerate(arms):
                foreign, ordinal, triplet=p.end(e,1-s)
                if foreign:
                    a.need(a.u32(secondary,52*i)==a.SENTINEL,"foreign key accidentally localized")
                    edge=maps[part][e]
                    side=1-s
                    pp=pgs[other]
                    local,head, far_tuple=panes[other].end(edge,side)
                    a.need(not local and far_tuple==triplet,"independent receiving role mismatch")
                    stats["sentinel_checks"]+=1
                else:
                    pp,head,edge,side=pg,ordinal,e,1-s
                at=52*pp.slot(head,edge)+28+12*side
                raw=rt.fetch(pp,head,a.NATIVE_MODE)[0][at:at+12]
                found,state,_=succ.find_anchor(rt,pg,h,a.NATIVE_MODE,raw)
                a.need(found==i and state[:2]==orientation,"typed predecessor drift")
                stats["typed_matches"]+=1
                for idx,(direction,rows) in enumerate(((1,fw),(0,rw))):
                    bits,_,_=delta.checked_dispatch(rt,state,primary,i,direction,rows[i],terms)
                    stats["dispatches"]+=1
                    for k,(q,_) in enumerate(arms):
                        ok,_=succ.run_gate(rt.n,k,bits)
                        a.need(ok==a.not_bit(rows[i],k),"individual direction gate drift")
                        truth[idx][ns[h],es[e],es[q]]=ok
                        stats["per_slot_tests"]+=1
    return truth,stats


EXPECTED = {
    "A": {("JOIN","FEED","BLUE"),("JOIN","RED","BLUE")},
    "B": {("PEER_BLUE","BLUE_GO","BLUE"),("PEER_BLUE","BLUE_OTHER","BLUE")},
}


def run(repo,modules):
    old=a.load_pinned(repo)
    model=a.parse_model(a.fixture(),old)
    succ=old.exact_helper(repo,"omega_absolute_011/navigation/native_successor_011.py","_o15_dir_succ")
    delta=old.exact_helper(repo,"omega_absolute_013/road/turn_delta_013.py","_o15_dir_delta")
    rt=old.helper_runtime(succ.load_turn(repo),succ,repo,modules)
    variants=[]
    n=Counter()
    for order in (0,1):
        data, panes, binding=a.compile_layout(model,order)
        initial,stats=native_masks(model,data,panes,rt,succ,delta)
        n.update(stats)
        for departure in CASES:
            altered,bit=remove_marker(panes,binding,departure)
            updated,stats=native_masks(model,data,altered,rt,succ,delta)
            n.update(stats)
            wanted=EXPECTED[departure]
            rejects={k for k,ok in initial[0].items() if ok and not updated[0][k]}
            added={k for k,ok in initial[0].items() if not ok and updated[0][k]}
            a.need(rejects==wanted and not added and initial[1]==updated[1],
                   "unexpected bidirectional, transposed or expanded scope")
            variants.append({"layout":order,"barred_departure":departure,"removed_flag":hex(bit),
                             "new_forward_vetoes":sorted(rejects),"reverse_dispatch_unchanged":True,
                             "fresh_page_sha256":{p:a.digest(q.raw) for p,q in altered.items()},
                             "one_copy_change_refused":True})
    return {"schema":"omega015-directional-seam-veto-v1","base_commit":a.BASE,
            "release":a.HOLD,"graph_sha256":model.graph_sha256,"variants":variants,
            "totals":dict(n),"scope":"fictional control; missing marker veto, not proof of native permission",
            "live_provider_resolved":False,"native_route_proven":False,"H26_or_original_used":False,
            "traffic_permission_proven":False,"iso_written":False,"new_gates_promoted":[]}


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("--repo",required=True,type=Path)
    p.add_argument("--modules",required=True,type=Path)
    ns=p.parse_args()
    try:
        sys.stdout.buffer.write(a.canonical(run(ns.repo.resolve(),ns.modules.resolve())))
        return 0
    except (OSError,ValueError) as e:
        print("refused: "+str(e),file=sys.stderr)
        return 2


if __name__=="__main__":
    sys.exit(main())
