#!/usr/bin/env python3
"""Original local reparent witness through unchanged solution-row writer.

A fixed-arrival subgraph control. It does not execute the global search,
route permissions, live provider, finalization, or navigation guidance.
"""
from argparse import ArgumentParser
import json
from pathlib import Path
import struct
import subprocess

import native_route_join_014 as lane


def run(repo, modules, original):
    require=lane.need
    v13=lane.load_013(repo)
    previous=v13.load_012(repo)
    old=previous.load_previous(repo)
    rt=old.Runtime(repo,modules,original)
    n=rt.n
    lane.stock_bindings(n)
    cfg=previous.SCOPE[0]
    parcel,mode=cfg[0],0
    pg=rt.page(parcel)
    start=(cfg[1],cfg[2])
    depth,adj,_,_=previous.checked_adjacency(old,rt,pg,start,4)
    expected={}
    slot_of={}
    for a,options in adj.items():
        for b,slot in options:
            f,_,_,_,length=pg.edges[b[1]]
            expected[a,b]=old.predicted_cost(f,length,*n.tables[mode][1:])[1]
            slot_of[a,b]=slot
    fixture=previous.twin_path(depth,[(a,b,w) for (a,b),w in expected.items()],start,5)
    require(fixture and tuple(fixture[1::2])==(49,67),"lost exact original unequal arrivals")
    fast,lo,slow,hi=fixture
    require(fast[-1]==slow[-1],"different physical terminal states")
    q=previous.Frontier(n)
    index=v13.NativeIndex(n,q.nodes)
    parent,_,_=previous.init_original(old,rt,pg,cfg,mode)
    root_data=v13.raw_candidate(previous,old,rt,pg,cfg[4],pg.slot(cfg[4],cfg[2]),mode,0)
    raw,_=previous.node_from_native(n,root_data)
    rr=q.add_node(parent)
    rooted,_=previous.stock_link(n,raw,rr,0)
    root=q.add_node(v13.mark_direction(n,rooted,0))
    q.mutate("push",root)
    index.mutate(root)
    admission_trace=[]
    memo={}
    state_of={root:start}

    def arrive(path):
        src,current=start,root
        for dst in path:
            edge=src,dst
            meta,_=previous.stock_meta(n,q.nodes[current],q.nodes[lane.u32(q.nodes[current])])
            slot=slot_of[edge]
            if edge not in memo:
                candidate,gate=old.one_cut(rt,pg,src[0],mode,meta[0x18:0x24],slot,src[1])
                require(candidate and gate["native_gate_passed"] and lane.u32(candidate)==
                        parcel<<12|dst[1], "exact local predecessor rejected original arm")
                memo[edge]=v13.raw_candidate(previous,old,rt,pg,src[0],slot,mode,0)
            data=memo[edge]
            require((lane.u32(data,4),lane.typed(data,0x0c),lane.u32(data,0x28))==
                    (parcel<<12|dst[0],pg.local[dst[0]],expected[edge]),
                    "original bound candidate differs from independent topology/score")
            incumbent,scalar,kind=index.locate(meta,data,0)
            require(not incumbent or state_of[incumbent]==dst,"typed index joined a different fixture target")
            before=lane.u32(q.nodes[incumbent],lane.G) if incumbent else None
            disposition,total,steps=v13.admission(
                n,q.nodes,meta,v13.word(data,0x40,scalar),current,incumbent,0)
            if disposition=="new":
                payload,_=previous.node_from_native(n,data)
                linked,_=previous.stock_link(n,payload,current,total)
                incumbent=q.add_node(v13.mark_direction(n,linked,0))
                state_of[incumbent]=dst
                q.mutate("push",incumbent)
                index.mutate(incumbent,scalar)
            elif disposition=="better":
                require(before>total and lane.u32(q.nodes[incumbent])==current,
                        "actual incumbent pointer did not follow lower-cost parent")
                lowered,_=previous.lower_priority(n,q.nodes[incumbent],total)
                q.nodes[incumbent]=lowered
                q.mutate("decrease",incumbent)
                require(q.order().count(incumbent)==1,"repair duplicated a pending node")
            elif disposition=="held":
                require(before<=total,"stock hold unexpectedly retained a higher cost")
            else:
                raise ValueError("unexpected reverse match in one-sided reparent control")
            admission_trace.append((disposition,kind,before,total,steps))
            src,current=dst,incumbent
        return current

    def path_rows(ptr, path, expected_g):
        out,report=lane.walk_wing(n,q.nodes,ptr,0)
        independent=(cfg[4],start[0],*(s[0] for s in path))
        require([k for k,_,_ in out]==[parcel<<12|x for x in independent] and
                lane.u32(q.nodes[ptr],lane.G)==expected_g,
                "unchanged row writer did not expose exact expected physical history")
        return report

    a=arrive(slow)
    before=path_rows(a,slow,hi)
    b=arrive(fast)
    require(a==b and admission_trace[-1][:4]==("better","exact",hi,lo),
            "stock ordinary repair did not update the existing original terminal")
    after=path_rows(b,fast,lo)
    require(before["rows_sha256"]!=after["rows_sha256"],"documented repair did not change ordered rows")
    c=arrive(slow)
    require(a==c and admission_trace[-1][:4]==("held","exact",lo,hi),
            "worse original replay unexpectedly changed repaired incumbent")
    refused=path_rows(c,fast,lo)
    require(refused==after,"rejected stronger-cost input changed actual ordered rows")
    return {
        "schema":"omega014-native-reparent-rows-v1","base_commit":lane.BASE,"release":lane.NO_GO,
        "gates_promoted":[],"original_BeNeLux_iso_sha256":rt.original_sha,
        "original_MP0_sha256":lane.digest(rt.mp0),"original_parcel_sha256":lane.digest(pg.raw),
        "source_original_parcel":parcel,"mode":mode,"deliberate_original_arrival_scores":[hi,lo,hi],
        "selected_original_incumbent_scores":[hi,lo,lo],
        "same_native_terminal_pointer_in_all_arrivals":True,
        "same_physical_terminal_state_in_both_histories":True,
        "native_reparent_changed_ordered_solution_rows":True,
        "worse_replay_was_held_and_solution_rows_identical":True,
        "row_writer_before":before,"row_writer_after":after,"row_writer_after_worse":refused,
        "native_index_admission_and_queue_trace_sha256":lane.digest(
            lane.canonical([index.log,admission_trace,q.operations])),
        "native_SetDestination_or_RouteCalculation":False,
        "scope":"Fixed ordinary original local histories and owned numeric buffers; "
                "no live routing, guessed permission, or provider/allocator result."
    }


def main():
    p=ArgumentParser(description=__doc__)
    for k in ("repo","modules","original"):
        p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args()
    try:
        head=subprocess.check_output(["git","--no-replace-objects","-C",str(a.repo),"rev-parse","HEAD"],
                                     text=True,timeout=30).strip()
        lane.need(head==lane.BASE,"wrong exact OMEGA 013 base commit")
        print(json.dumps(run(a.repo,a.modules,a.original),sort_keys=True,indent=2))
    except (OSError,ValueError,KeyError,IndexError,struct.error,subprocess.SubprocessError) as ex:
        p.exit(2,f"OMEGA 014 NAV REPARENT HOLD: {ex}\n")


if __name__=="__main__":
    main()
