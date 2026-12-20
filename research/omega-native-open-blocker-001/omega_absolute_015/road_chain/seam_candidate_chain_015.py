#!/usr/bin/env python3
"""Detached authored seam candidate handoff. Never invoke a live provider or router."""
from argparse import ArgumentParser
from pathlib import Path
import sys

import author_seam_015 as a
import direction_seam_015 as d


def pack_case(report):
    return {"slot":report["native_gate_candidate_slot"],
            "stock_gate_passed":report["native_gate_passed"],
            "stock_exclusion_mask":report["native_local_exclusion_bits"],
            "has_partial_candidate":report["numeric_partial_candidate_only"] is not None}


def page_models(model, panes, rt, succ):
    rt.norms.clear()
    rt.outputs.clear()
    points=lambda v:tuple((x,y,z&0xffff) for x,y,z in v)
    return {k:succ.Page(model.pals[k],p.raw,p.s4,rt.j.wire_rows(p.raw)[1],
                         points(p.nodes),points(p.ext)) for k,p in panes.items()}


def run(repo,modules):
    old=a.load_pinned(repo)
    model=a.parse_model(a.fixture(),old)
    succ=old.exact_helper(repo,"omega_absolute_011/navigation/native_successor_011.py","_o15_chain_succ")
    rt=old.helper_runtime(succ.load_turn(repo),succ,repo,modules)
    res=[]
    for order in (0,1):
        owner,panes,binding=a.compile_layout(model,order)
        pgs=page_models(model,panes,rt,succ)
        src,peer=pgs["A"],pgs["B"]
        _raw,names,edges=owner["A"]
        west,join=names.index("WEST"),names.index("JOIN")
        feed,blue,red=(edges.index(x) for x in ("FEED","BLUE","RED"))
        prev,real_leg_digest=succ.actual_predecessor(rt,src,west,join,feed,a.NATIVE_MODE)
        seam_slot=src.slot(join,blue)
        first,report=succ.one_cut(rt,src,join,a.NATIVE_MODE,prev,seam_slot,feed)
        a.need(first is not None and a.u32(first,0)==src.p<<12|blue and a.u32(first,4)==a.SENTINEL,
               "native numeric candidate did not stop at unresolved foreign key")
        third=succ.typed(first,12)
        signed=(*third[:2], third[2] if third[2]<32768 else third[2]-65536)
        side=src.heads[join][seam_slot][1]
        target=a.lookup(binding,panes,"A",blue,side,signed)
        bhead,bedge,bside=(target[k] for k in ("local_head","edge","local_side"))
        a.need(owner["B"][1][bhead]=="PEER_BLUE" and owner["B"][2][bedge]=="BLUE",
               "wrong authored typed receiver")
        dest_primary=rt.fetch(peer,bhead,a.NATIVE_MODE)[0]
        pos=52*peer.slot(bhead,bedge)+28+12*bside
        a.need(dest_primary[pos:pos+12]==first[12:24],"actual stock far and receiver-local bytes differ")
        source_primary=rt.fetch(src,join,a.NATIVE_MODE)[0]
        near_at=52*seam_slot+28+12*side
        feeder=source_primary[near_at:near_at+12]
        x,y=(owner["B"][2].index(z) for z in ("BLUE_OTHER","BLUE_GO"))
        numeric,last=succ.one_cut(rt,peer,bhead,a.NATIVE_MODE,feeder,peer.slot(bhead,x),bedge)
        target_local=owner["B"][1].index("BLUE_ALT")
        a.need(numeric is not None and a.u32(numeric,0)==peer.p<<12|x
               and a.u32(numeric,4)==peer.p<<12|target_local,
               "unchanged receiver did not materialize the expected numerical candidate")
        refused_a,log_a=succ.one_cut(rt,src,join,a.NATIVE_MODE,prev,src.slot(join,red),feed)
        refused_b,log_b=succ.one_cut(rt,peer,bhead,a.NATIVE_MODE,feeder,peer.slot(bhead,y),bedge)
        a.need(refused_a is refused_b is None and not log_a["native_gate_passed"] and not log_b["native_gate_passed"],
               "an explicitly excluded control produced a candidate")
        altered,bit=d.remove_marker(panes,binding,"A")
        pgs_mark=page_models(model,altered,rt,succ)
        sm=pgs_mark["A"]
        pp,_=succ.actual_predecessor(rt,sm,west,join,feed,a.NATIVE_MODE)
        refused_direction,log_d=succ.one_cut(rt,sm,join,a.NATIVE_MODE,pp,sm.slot(join,blue),feed)
        a.need(refused_direction is None and not log_d["native_gate_passed"],"direction marker change failed to bar the handoff")
        res.append({"layout":order,"incoming_leg_sha256":real_leg_digest,
                    "first":{**pack_case(report),"stock_record_sha256":a.digest(first),
                             "unresolved_far_key":"0xfffffffe","source_S5":hex(a.u32(first,0))},
                    "second":{**pack_case(last),"stock_record_sha256":a.digest(numeric),
                              "target_S5":hex(a.u32(numeric,0)),"far_local_S4":hex(a.u32(numeric,4))},
                    "receiver_exact_typed_bytes_sha256":a.digest(first[12:24]),
                    "foreign_peer_handoff_performed_by_private_reader":True,
                    "native_negative_controls":{"at_source_pair":pack_case(log_a),
                                                "at_receiver_pair":pack_case(log_b),
                                                "before_handoff_missing_marker":{**pack_case(log_d),"cleared_bit":hex(bit)}}})
    return {"schema":"omega015-detached-author-seam-candidate-chain-v1","base_commit":a.BASE,
            "release":a.HOLD,"graph_sha256":model.graph_sha256,"controls":res,
            "native_provider_or_full_route_executed":False,"live_route_proven":False,
            "H26_or_original_used":False,"traffic_permission_proven":False,"iso_written":False}


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True)
    p.add_argument("--modules",type=Path,required=True)
    ns=p.parse_args()
    try:
        sys.stdout.buffer.write(a.canonical(run(ns.repo.resolve(),ns.modules.resolve())))
    except (OSError,ValueError) as e:
        print("refused: "+str(e),file=sys.stderr)
        return 2
    return 0


if __name__=="__main__":
    sys.exit(main())
