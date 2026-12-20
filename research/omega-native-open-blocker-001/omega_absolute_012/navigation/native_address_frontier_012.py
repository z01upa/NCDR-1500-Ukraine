"""Fresh stock numeric address selection -> exact original S5 -> local stock queue.

Separate offline control; no live address API, CoLocation, SetDestination,
end-to-end route, original allocator, or native provider is claimed.
"""
from __future__ import annotations

from argparse import ArgumentParser
from pathlib import Path
from importlib.util import module_from_spec, spec_from_file_location
import json
import struct
import subprocess
import sys

import native_frontier_012 as frontier

ADDRESS = frontier.TREE / "omega_absolute_010/navigation/native_address_chain_010.py"
ADDRESS_SHA = "9d4d2860f9d09c0d27d67fdbf3844844c11f8344fdb604414596a2782eb64fed"
STOCK_FRONTIER_SHA = "462eb3ccab8a0fbd4c0addbe89f12cb6f25a14bd8407748599adbff1527fbc6e"
BIND_RECEIPT = frontier.TREE / "omega_absolute_011/navigation/NATIVE-SUCCESSOR-011.json"
BIND_RECEIPT_SHA = "e3276368f92c8b0ebf040f4fadb0bf5f3af926c4153414eccb486320d6f4f30f"


def audited_entry(repo,old):
    path=repo/ADDRESS
    raw=old.exact_file(path,ADDRESS_SHA)
    # Explicitly bind the same SHA-pinned module OMEGA 011 uses.
    sys.modules["turn_filter_010"]=old.load_turn(repo)
    spec=spec_from_file_location("_omega012_pinned_address",path)
    n=module_from_spec(spec)
    sys.modules[spec.name]=n
    exec(compile(raw,str(path),"exec"),vars(n))
    return n


def select_seed(old,rt,pg,address_edge,previous,now,frozen_stitch=None):
    arrivals=[]
    for prev,at in ((previous,now),(now,previous)):
        if at not in pg.heads or prev not in pg.heads or not all(
                pg.admit(x,rt.n.tables,rt.speeds) for x in (prev,at)):
            continue
        if pg.target_tuples(at).count(pg.local[prev])!=1:
            continue
        anchor=pg.slot(at,address_edge)
        masks,_=rt.turn.oracle(rt.turn.source_arms(pg.heads[at],pg.edges),anchor)
        for s,(other,side) in enumerate(pg.heads[at]):
            far=pg.local_far((other,side))
            if s==anchor or masks>>s&1 or far in (None,prev,at) or old.road_class(pg.edges[other][0])==9:
                continue
            if frozen_stitch and (at!=frozen_stitch["S4_head"] or
                                  s!=frozen_stitch["native_gate_candidate_slot"]):
                continue
            try:
                depth,*_=frontier.checked_adjacency(old,rt,pg,(far,other),3)
            except ValueError as e:
                if str(e)=="unsupported exact original scope":
                    continue
                raise
            arrivals.append((len(depth),(pg.p,far,other,prev,at,address_edge,(0,))))
    frontier.need(arrivals,"no supported original address-edge endpoint with local successor")
    return min(arrivals,key=lambda row:(-row[0],row[1]))[1]


def run(repo, modules, original):
    need=frontier.need
    git=["git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"]
    need(subprocess.check_output(git,text=True,timeout=30).strip()==frontier.BASE,
         "wrong exact OMEGA 011 revision")
    need(frontier.digest(Path(frontier.__file__).read_bytes())==STOCK_FRONTIER_SHA,
         "wrong component frontier helper")
    old=frontier.load_previous(repo)
    a=audited_entry(repo,old)
    rt=old.Runtime(repo,modules,original)
    old.caller_linkage(rt.n)
    frontier.phase_binding(rt.n)
    before=json.loads(old.exact_file(repo/old.TREE/old.PRIOR,old.PRIOR_PIN))
    known={item["control"]:item for item in before["original_address_chain"]["original_positive_full_chains"]}
    before011=json.loads(old.exact_file(repo/BIND_RECEIPT,BIND_RECEIPT_SHA))["one_exact_address_boundary_stitch"]
    sha,inputs,names=a.read_original(repo,original)
    need(rt.original_sha==sha and rt.mp0==inputs.pop("MP0"),"not the exact same original MP0")
    tool=a.load(repo/a.TREE/a.STREET_CHAIN,a.STREET_CHAIN_PIN)
    _,m=tool.lab(repo,modules)
    mp=rt.mp0
    cases=tuple(a.CONTROLS[x] for x in (0,4))
    targets={t[-3] for t in cases}
    footprint,count=a.owner_footprints(m[0],mp,targets)
    result=[]
    for label,city,primary,street,owner,query,section in cases:
        chosen,_=a.resolve(names,city,primary,street)
        need(chosen is not None and chosen[0]==owner, "original exact name chain")
        _,rd,proof=chosen
        order,spatial=a.traverse(m,mp,rd)
        wire,rows,collection=a.collect(m,mp,order,owner,footprint[owner])
        hit,selection=a.candidate_choice(m,wire,rows,query)
        miss,negative=a.candidate_choice(m,wire,rows,999998)
        need(hit is not None and miss is None and negative["key_untouched"],
             "wrong-number control was not separated before the arc")
        i,k,s=hit
        p,e=divmod(k,4096)
        need(rows[k][2][s]==section and frontier.u32(wire,52*i)==k and
             known[label]["selected_key"]==f"0x{k:08x}" and
             frontier.digest(wire)==known[label]["collected_native_sha256"],
             "fresh genuine selector differs from immutable original address control")
        bins,qproof=a.quantizer(m,wire,rows,hit,query,True)
        pg=rt.page(p)
        row,_,shape=a.geometry(m,pg.raw,e,bins)
        need(row["ends"][0][0] is False and row["ends"][1][0] is False and
             shape==known[label]["native_edge_geometry_and_position"],
             "fresh original numeric geometry differs from proven address record")
        early=None
        if label=="query_matches_second_parcel_only":
            owning=tuple(pp for pp in order if any(pp==x for x,_ in footprint[owner]))
            need(owning==(578,1158) and p==1158, "wrong ordered original address parcel")
            subset={key:v for key,v in rows.items() if key>>12==owning[0]}
            subtle,report=a.candidate_choice(m,wire[:52*len(subset)],subset,query)
            need(subset and subtle is None and report["key_untouched"],
                 "first real parcel should not yield an exact number")
            early={"first_parcel":owning[0],"later_parcel":p,"first_parcel_key_untouched":True,
                   "evidence":report}
        frozen=before011["component"] if label==before011["address_control"] else None
        cfg=select_seed(old,rt,pg,e,row["ends"][0][1],row["ends"][1][1],frozen)
        graph,_=frontier.mode_control(old,rt,pg,cfg,0,3)
        if frozen:
            need(graph["source_seed_candidate_sha256"]==frozen["numeric_partial_candidate_only"]["candidate_record_sha256"]
                 and before011["prior_selected_exact_physical_S5"]==f"0x{k:08x}",
                 "fresh address physical anchor does not bind the known 011 candidate")
        need(len(graph["headed_path_from_native_parent_pointers_only"])>=2,
             "address seed does not exercise subsequent original expansions")
        result.append({
            "address_fixture":label,"physical_S5_from_fresh_stock_numeric_match":f"0x{k:08x}",
            "name_hierarchy_is_read_only_host_resolution":True,
            "typed_route_control_uses_an_exact_endpoint_not_house_coordinates":True,
            "original_name_row_sha256":frontier.digest(frontier.blob(proof)),
            "stock_candidate_buffer_sha256":frontier.digest(wire),"stock_spatial_order":spatial,
            "stock_exact_number_match":selection,"stock_number_miss_never_entered_the_queue":negative,
            "genuine_earlier_parcel_miss":early,"stock_address_geometry_was_rechecked":True,
            "stock_address_class_control":qproof,
            "fresh_original_address_to_detached_queue_control":graph})
    return {"schema":"omega012-original-address-frontier-v1","base_commit":frontier.BASE,
            "release":"BLOCKER 001 / NO_GO","original_iso_sha256":sha,"original_MP0_sha256":frontier.digest(mp),
            "fresh_owner_footprint_parcels":count,"immutable_source_address_py_sha256":ADDRESS_SHA,
            "immutable_stock_frontier_sha256":STOCK_FRONTIER_SHA,"fixtures":result,
            "same_live_session_or_native_address_provider":False,"house_position_used_as_live_coordinate":False,
            "native_CoLocation_SetDestination_RouteCalculation":False,"gates_promoted":[]}


def main():
    p=ArgumentParser(description=__doc__)
    for name in ("repo","modules","original"):
        p.add_argument("--"+name,type=Path,required=True)
    x=p.parse_args()
    try:
        print(json.dumps(run(x.repo,x.modules,x.original),indent=2,sort_keys=True))
    except (OSError,ValueError,KeyError,IndexError,struct.error,subprocess.SubprocessError) as e:
        p.exit(2,f"OMEGA 012 ADDRESS FRONTIER HOLD: {e}\n")


if __name__=="__main__":
    main()
