"""Exact original address selection -> stock membership and local route nodes.

Holds at the real provider and system boundary. This is not SetDestination,
a live address operation, a search from house coordinates, or RouteCalculation.
"""
from __future__ import annotations

from argparse import ArgumentParser
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import json
import struct
import subprocess
import sys

import native_indexed_frontier_013 as core

DEP = core.PREV.with_name("native_address_frontier_012.py")
DEP_SHA = "680902eaa6a4e55f2aeb49a3a0238152ae32c742efc75eac171bb218b1ab5982"
RECEIPT = core.PREV.with_name("NATIVE-ADDRESS-FRONTIER-012.json")
RECEIPT_SHA = "275bf56ca6880a3c5449d897de6bc62219ec5b7794b0afa68864ac1fbc509c03"
CORE_SHA = "4008e6001c74eb1de404a0304b9f94908d3006f1d0199e7ae35b368554fded3b"


def run(repo, modules, original):
    need=core.require
    head=subprocess.check_output(["git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"],text=True,timeout=30).strip()
    need(head==core.BASE,"wrong exact OMEGA 012 base commit")
    need(core.digest(Path(core.__file__).read_bytes())==CORE_SHA,"wrong OMEGA 013 stock index component")
    prior=core.load_012(repo)
    old=prior.load_previous(repo)
    rt=old.Runtime(repo,modules,original)
    core.bindings(rt.n)
    dep=repo/DEP
    src=old.exact_file(dep,DEP_SHA)
    sys.modules["native_frontier_012"]=prior
    spec=spec_from_file_location("_omega013_pinned_address_control",dep)
    addrctl=module_from_spec(spec)
    sys.modules[spec.name]=addrctl
    exec(compile(src,str(dep),"exec"),vars(addrctl))
    a=addrctl.audited_entry(repo,old)
    original_sha,resources,names=a.read_original(repo,original)
    need(original_sha==rt.original_sha and resources.pop("MP0")==rt.mp0,
         "address and stock route component inputs differ")
    paper=json.loads(old.exact_file(repo/RECEIPT,RECEIPT_SHA))

    # Keep only the original address where the correct street is in both
    # parcels, but the exact number is accepted only in the later parcel.
    label,city,primary,street,owner,query,section=a.CONTROLS[4]
    prior_fixture=next(v for v in paper["fixtures"] if v["address_fixture"]==label)
    chosen,_=a.resolve(names,city,primary,street)
    need(chosen is not None and chosen[0]==owner,"original city/street owner mismatch")
    _,rd,hierarchy=chosen
    tool=a.load(repo/a.TREE/a.STREET_CHAIN,a.STREET_CHAIN_PIN)
    _,m=tool.lab(repo,modules)
    order,_=a.traverse(m,rt.mp0,rd)
    footprint,count=a.owner_footprints(m[0],rt.mp0,{owner})
    areas=tuple(x for x in order if any(x==v[0] for v in footprint[owner]))
    need(areas==(578,1158),"original order of the two same-street parcels differs")
    wire,rows,_=a.collect(m,rt.mp0,order,owner,footprint[owner])
    hit,selection=a.candidate_choice(m,wire,rows,query)
    absent,wrong=a.candidate_choice(m,wire,rows,999998)
    first={key:v for key,v in rows.items() if key>>12==areas[0]}
    early,probe=a.candidate_choice(m,wire[:52*len(first)],first,query)
    need(hit and first and early is None and absent is None and wrong["key_untouched"] and probe["key_untouched"],
         "same input should miss in exact first parcel and at unmatched house number")
    i,key,s=hit
    parcel,edge=divmod(key,4096)
    edge_key=f"0x{key:08x}"
    need(parcel==areas[1] and rows[key][2][s]==section and core.u32(wire,52*i)==key and
            prior_fixture["physical_S5_from_fresh_stock_numeric_match"]==edge_key and
            core.digest(wire)==prior_fixture["stock_candidate_buffer_sha256"],
            "fresh original native numeric selector selected another arc")
    bins,_=a.quantizer(m,wire,rows,hit,query,True)
    pg=rt.page(parcel)
    row,_,_=a.geometry(m,pg.raw,edge,bins)
    need(all(v[0] is False for v in row["ends"]),"scope excludes external physical address edge")
    cfg=addrctl.select_seed(old,rt,pg,edge,row["ends"][0][1],row["ends"][1][1])
    mode,side=0,1
    n=rt.n
    root=(cfg[1],cfg[2])
    depth,adj,_,_=prior.checked_adjacency(old,rt,pg,root,3)
    expected=prior_fixture["fresh_original_address_to_detached_queue_control"]["headed_path_from_native_parent_pointers_only"]
    seed_parent,seed_root,input_sha=prior.init_original(old,rt,pg,cfg,mode)
    need(len(expected)>=2 and input_sha==
         prior_fixture["fresh_original_address_to_detached_queue_control"]["source_seed_candidate_sha256"],
         "address-selected native root differs from exact original harness")
    q=prior.Frontier(n)
    idx=core.NativeIndex(n,q.nodes,count=3)
    parent=q.add_node(seed_parent)
    seeded,_=prior.stock_link(n,seed_root,parent,0)
    node=q.add_node(core.mark_direction(n,seeded,side))
    idx.mutate(node)
    q.mutate("push",node)
    admitted=[]
    st=root
    for e,s4,score in expected:
        want=(int(s4,16)&4095,int(e,16)&4095)
        allowed=next((k for t,k in adj.get(st,()) if t==want),None)
        need(allowed is not None and depth[want]<=3 and q.mutate("pop")==node,
             "native queue address node does not reach proven original local transition")
        current=q.nodes[node]
        meta,_=prior.stock_meta(n,current,q.nodes[core.u32(current)])
        part,observation=old.one_cut(rt,pg,st[0],mode,meta[0x18:0x24],allowed,st[1])
        need(part is not None and observation["native_gate_passed"] and core.u32(part)==int(e,16) and
             core.u32(part,4)==int(s4,16),"wrong physical outgoing candidate from address queue")
        cand,_=prior.finish_candidate(rt,pg,st[0],allowed,mode,part)
        got,scalar,classification=idx.locate(meta,cand,side)
        action,total,_=core.admission(n,q.nodes,meta,core.word(cand,0x40,scalar),node,got,side)
        need(not got and action=="new" and total==score,"original address candidate not a new verified index member")
        base,_=prior.node_from_native(n,cand)
        base,_=prior.stock_link(n,base,node,total)
        new=q.add_node(core.mark_direction(n,base,side))
        idx.mutate(new,scalar)
        q.mutate("push",new)
        again,cached,other=idx.locate(meta,cand,side)
        action2,g2,_=core.admission(n,q.nodes,meta,core.word(cand,0x40,cached),node,again,side)
        need(again==new and scalar==cached and g2==total and other=="exact" and action2=="held",
             "live stock index fragment did not distinguish repeat exact local member")
        admitted.append([e,s4,total,classification,other,action2,core.digest(cand)])
        st,node=want,new
    need(q.mutate("pop")==node and not q.order(),"final stocked local address queue node not reached")
    for slot in range(idx.count):
        for p in reversed(idx.chain(slot)):
            idx.mutate(p,remove=True)
    need(not any(idx.table),"stock unlink did not clean all address-control bucket positions")
    return {"schema":"omega013-original-address-to-stock-index-v1","release":"BLOCKER 001 / NO_GO",
            "base_commit":core.BASE,"gates_promoted":[],
            "original_BeNeLux_iso_sha256":original_sha,"original_MP0_sha256":core.digest(rt.mp0),
            "address_component_pin":DEP_SHA,"frozen_address_receipt_pin":RECEIPT_SHA,"new_core_source_pin":CORE_SHA,
            "original_name_resolution_uses_host_structural_reader":True,
            "original_name_hierarchy_rows_sha256":core.digest(core.stable(hierarchy)),
            "original_spatial_parcels":list(areas),"exact_number":query,
            "exact_original_first_parcel_lookup_untouched":probe,
            "wrong_number_key_untouched_no_admission":wrong,
            "stock_exact_numeric_selection":selection,"original_numeric_selected_S5":edge_key,
            "native_route_seed_uses_address_S5_endpoint_not_house_coordinates":True,
            "original_numeric_seed_candidate_sha256":input_sha,"actual_index_queue_and_admission_steps":admitted,
            "owner_footprint_input_parcels":count,"actual_index_heap_trace_sha256":core.digest(core.stable([idx.log,q.operations])),
            "native_address_API_SetDestination_or_RouteCalculation":False,
            "live_provider_or_original_allocator":False}


def main():
    p=ArgumentParser(description=__doc__)
    for k in ("repo","modules","original"):
        p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args()
    try:
        print(json.dumps(run(a.repo,a.modules,a.original),sort_keys=True,indent=2))
    except (OSError,ValueError,KeyError,IndexError,struct.error,subprocess.SubprocessError) as e:
        p.exit(2,f"OMEGA 013 INDEXED ADDRESS HOLD: {e}\n")


if __name__=="__main__":
    main()
