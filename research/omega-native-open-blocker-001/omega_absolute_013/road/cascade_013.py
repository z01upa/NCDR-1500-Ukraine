#!/usr/bin/env python3
"""Bounded continuous stock control: selection of the first nonexcluded slot.

Same exact ordinary body page; incoming edge identity and candidate gate can
be measured without a reconstructed route object. No stock policy assumed.
"""
from argparse import ArgumentParser
from pathlib import Path
import struct
import subprocess
import sys

import turn_delta_013 as d

CASE = d.Target(d.BNL, d.CASES[0][0].page_sha256, 93, 115,
                d.LocalEnd(286, 0), d.LocalEnd(243, 1))
STEP_EXHAUSTED = 0x10AC598
STEP_SURVIVES = 0x10AC204


def cascade(rt, succ, pg, h, s, anchor):
    n = rt.n
    prim, sec, _ori, _, _ = rt.fetch(pg,h,d.MODE)
    t = d.terms(pg, h)
    fwd, rev, _masks = d.numeric_rows(t)
    excluded = (fwd if s else rev)[anchor]
    d.need(excluded & (1<<anchor), "global route policy is needed; this cut must not replace it")
    current = next((i for i in range(len(t)) if not (excluded & (1<<i))), len(t))
    e, _side = pg.heads[h][anchor]
    p = pg.local_far(pg.heads[h][anchor])
    d.need(p is not None and p != h and len(set(pg.target_tuples(h))) == len(t), "no unique original predecessor")
    prev_prim = rt.fetch(pg,p,d.MODE)[0]
    j = pg.slot(p,e)
    c = j*d.SIZE+28+12*pg.heads[p][j][1]
    selected, state, log = succ.find_anchor(rt,pg,h,d.MODE,prev_prim[c:c+12])
    d.need(selected == anchor, "native predecessor chosen by physical tuple disagrees")
    d.need(succ.NEIGH == rt.turn.NEIGHBORS and succ.OTHER ==
           struct.unpack_from("<I",n.nav,0x10AC25C-0xfd1000)[0],
           "caller layout primary or secondary differs")
    meta, neigh, other = rt.turn.NODE_META, succ.NEIGH, succ.OTHER
    def setup(v):
        v.put(meta+0x38,state)
        v.put(n.STACK+0x14,struct.pack("<I",len(t)))
        v.put(neigh,prim+succ.GUARD)
        v.put(other,sec+succ.GUARD)

    stop = STEP_EXHAUSTED if current == len(t) else STEP_SURVIVES
    _, v, events = n.leaf(b"", (d.ENTRY,0x010AC1A8), {"r8":s,"r10":meta,"r13":neigh}, 0,
              stop=stop,
              allowed=((0x010AC72C,0x010AC79C),(0x010AC1D0,0x010AC202)),
              setup=setup,budget=600,
              watch=((n.STACK+0x28,n.STACK+0x2c,"stock advancing index"),
                     (n.STACK+0x18,n.STACK+0x1c,"stock advancing secondary cursor"),
                     (neigh,neigh+len(prim)+len(succ.GUARD),"read-only primary"),
                     (other,other+len(sec)+len(succ.GUARD),"read-only secondary")))
    d.need(v.regs()["r11"]==excluded and v.regs()["r12"]==neigh+d.SIZE*current and
           v.read(n.STACK+0x28,4)==struct.pack("<I",current) and
           v.read(n.STACK+0x18,4)==struct.pack("<I",other+d.SIZE*current) and
           v.read(neigh,len(prim)+len(succ.GUARD))==prim+succ.GUARD and
           v.read(other,len(sec)+len(succ.GUARD))==sec+succ.GUARD,
           "actual native dispatcher/loop iterator or guard bytes differ")
    trace = [q["value"] for q in events if q["kind"]=="WRITE" and q["addr"]==n.STACK+0x28]
    d.need(trace == list(range(current+1)), "stock cursor did not advance through exact rejected slots")
    reads = [q["value"] for q in events if q["kind"]=="READ" and q["pc"]=="0x010AC1FA"]
    d.need(reads == list(range(min(current+1,len(t)))), "stock filter did not visit expected slots")
    d.need(all(q["kind"]=="READ" for q in events if q["addr"] in
               range(neigh,neigh+len(prim)+len(succ.GUARD)) or q["addr"] in
               range(other,other+len(sec)+len(succ.GUARD))), "stock modified an input record")
    return {"direction_abi":s,"stock_predecessor_slot":selected,
            "stock_typed_match_steps":log["steps"], "continuous_stock_dispatch_and_loop_steps":v.steps,
            "tested_slots":reads,"current_slot_sequence":trace,
            "first_not_excluded_here":None if current==len(t) else current,
            "early_exclusion_mask":excluded, "stop_before":f"0x{stop:08X}"}


def run(repo, modules, original):
    commit = subprocess.check_output(["git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"],
                                     timeout=20,text=True).strip()
    d.need(commit==d.BASE,"expected exact OMEGA 012 checkout")
    succ = d.load(repo, "omega_absolute_011/navigation/native_successor_011.py", "_o13_cascade_successor")
    typ = d.load(repo, "omega_absolute_012/road/typed_incidence_012.py", "_o13_cascade_incidence")
    rt = succ.Runtime(repo,modules,original)
    d.need(d.digest(rt.mp0)==d.BNL,"exact original MP0 differs")
    binding = rt.turn.static_binding(rt.n)
    page = rt.page(CASE.parcel)
    orig = typ.parse_page(page.raw)
    a,b,far = d.role_check(orig,CASE,d.BNL,page.p)
    d.need((a,b,far)==(0,1,111), "underlying exact body changed")
    evidence={}
    for variant in d.ROLES:
        edit,plan=d.compile_exclusions(orig,CASE,d.BNL,page.p,variant)
        d.readback(orig,edit,CASE,plan,variant,typ.parse_page)
        rt.norms.clear()
        rt.outputs.clear()
        base, edges = rt.j.wire_rows(edit)
        pg = succ.Page(page.p,edit,dict(rt.j.heads(base,edges)),edges,page.local,page.external)
        evidence[variant] = {"page_sha256":d.digest(edit),"one_bit_wire_edits":[list(x) for x in plan],
                            "forward":cascade(rt,succ,pg,CASE.head,1,a),
                            "reverse":cascade(rt,succ,pg,CASE.head,0,b)}
    for variant, target in {"original":(1,0),"pair_only":(None,None),
                             "direction_only":(None,0),"both":(None,None)}.items():
        d.need(tuple(evidence[variant][name]["first_not_excluded_here"]
                     for name in ("forward","reverse"))==target,
               "continuous candidate-loop effect differs from monotone control")
    return {"schema":"omega-absolute-013/road/cascade/1","base":d.BASE,"status":d.HOLD,
            "level":"detached_stock_continuous_before_candidate_policy",
            "parcel":CASE.parcel,"S4":CASE.head,"ordered_S5_ends":[[286,0],[243,1]],
            "media_sha256":rt.original_sha,"original_mp0_sha256":d.BNL,"stock_boundaries":binding,
            "stock_numerical_paths":8,"variant_traces":evidence,
            "whole_route_or_policy_executed":False,"H26_loaded_into_stock":False,"media_emitted":False}


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True)
    p.add_argument("--modules",type=Path,required=True)
    p.add_argument("--original",type=Path,required=True)
    args=p.parse_args()
    sys.stdout.buffer.write(d.canonical(run(args.repo,args.modules,args.original)))


if __name__ == "__main__":
    main()
