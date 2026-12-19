#!/usr/bin/env python3
"""Reissue exact old structural turn witnesses in the new S10 key namespace.

Computes local S4 slots from actual new MP0 pages. Does not encode a turn
permission, alter native mask/marker fields, or claim a native route.
"""
from collections import Counter
from pathlib import Path

from s10_common_010 import ATOMS, OUTPUT, canonical, digest, need, source_inputs
from s10_mp0_010 import arguments,publish
from s10_readback_010 import independent,witness_rows

WITNESS = "7a059a463587b557edb51eb01344bff0037227134bd127d7f71e760fcf0a8ad0"
SCHEMA = "omega010-s10-structural-turn-witness-reissued-v1"
PRIVATE = "TURNS-S4-S5.NON_DRIVABLE.private.jsonl"
RECEIPT = "TURN-REBIND-010.json"


def slot(pages, copy, arrival):
    parcel,edge,wire_sign = copy
    page = pages[parcel]
    side = int((wire_sign==1)==arrival)
    row = page.edges[edge]
    foreign,node = row["ends"][side]
    if foreign:
        return None
    o = page.arms[node].index((edge,side))
    mask = row["opaque"][2+side]
    other_flag = bool(row["flags"] & (0x100 << (1-side)))
    return (parcel,node),(edge,side,o,mask,other_flag)


def transition(pages, incoming, outgoing):
    found=[]
    for a in incoming:
        left=slot(pages,a,True)
        if left is None:
            continue
        for b in outgoing:
            right=slot(pages,b,False)
            if right is not None and right[0]==left[0]:
                found.append([list(left[0]),list(left[1]),list(right[1])])
    need(len(found)==1,"missing/ambiguous unique local S4 anchor on reissued path")
    return found[0]


def run(source,capsule,legacy):
    proof,decoded = independent(source,capsule)
    blob = (capsule/OUTPUT).read_bytes()
    witness = (capsule/ATOMS).read_bytes()
    need(digest(blob)==proof["mp0_sha256"] and digest(witness)==proof["atom_bindings_sha256"],
         "changed verified compilation between reads")
    need(0 < legacy.stat().st_size <= 2**20,"wrong pinned legacy turn witness size")
    old,_ = source.wire.regular(legacy,legacy.stat().st_size)
    need(digest(old)==WITNESS,"unverified 006 physical turn witnesses")
    idx = {(rec[0],source.ways[rec[0]][0],rec[1]):(rec,copies)
           for rec,copies in witness_rows(source,blob,witness)}
    stats=Counter()
    used=set()
    header={"schema":SCHEMA,"mp0_sha256":proof["mp0_sha256"],"release":"NO_GO",
            "source_osm_sha256":source.pins["source_h26_osm_sha256"],"legacy_witness_sha256":WITNESS,
            "new_atom_map_sha256":proof["atom_bindings_sha256"]}
    out=[canonical(header)+b"\n"]
    for line in old.splitlines():
        rel,value,scope,legacy_path = source.wire.json_strict(line)
        need(type(rel) is int and rel not in used and 2 <= len(legacy_path) <= 1024,
             "wrong legacy witness path/identity")
        used.add(rel)
        shape=[]
        reissued=[]
        for w,v,i,sign,direction,prior in legacy_path:
            record,copies=idx[w,v,i]
            _,_,a,b,ascending,_,_,past=record
            start,end=(a,b) if sign==1 else (b,a)
            need(sign in (1,-1) and direction==(sign if ascending else -sign) and
                 sorted(prior)==sorted(x[:2] for x in past),"wrong old incidence/orientation")
            if shape:
                need(shape[-1][1]==start,"OSM node identity is not contiguous")
            shape.append((start,end))
            xyz=[]
            for p,j,chord,forward,_ in copies:
                k, = [key[1] for key in past if key[0]==p]
                need(chord==0 and j not in decoded[p].paths and forward is ascending,
                     "compiled S10 illegally contracted one declared restriction limb")
                xyz.append([p,j,sign if forward else -sign])
                stats["rebound_physical_step_copies"]+=1
                stats["changed_numeric_step_copies"]+=j!=k
            stats["step_has_reciprocal_pair"]+=len(xyz)==2
            stats["steps"]+=1
            reissued.append([w,v,i,sign,start,end,xyz])
        transitions=[]
        for inbound,outbound in zip(reissued,reissued[1:]):
            pair=transition(decoded,inbound[-1],outbound[-1])
            transitions.append(pair)
            # Raw mask +4/+5 and projected marker bits proven by the separate
            # stock local leaf. Here we log the already-held bytes only.
            stats["local_transitions"]+=1
            stats["existing_out_mask_is_ff"]+=pair[2][3]==255
            stats["existing_opposite_marker_present"]+=pair[2][4]
        stats["paths"]+=1
        stats["paths_with_reciprocal_copies"]+=any(len(step[-1])==2 for step in reissued)
        stats["paths_with_more_than_two_steps"]+=len(reissued)>2
        out.append(canonical([rel,value,scope,reissued,transitions])+b"\n")
    need((stats["paths"],stats["steps"],stats["paths_with_reciprocal_copies"],
          stats["local_transitions"],stats["paths_with_more_than_two_steps"])==(1293,2589,55,1296,3),
         "unexpected structural path corpus")
    private=b"".join(out)
    summary=dict(header, source_qualification_is_not_permission=True, all_unresolved_remain_held=True,
                 native_rule_encoding_emitted=False, live_native_transition_or_route_tested_here=False,
                 s4_anchor_candidate_lanes_read_from_new_graph=True,
                 private_witness_sha256=digest(private), statistics=dict(stats))
    return summary,{PRIVATE:private,RECEIPT:canonical(summary)+b"\n"}


def main():
    p=arguments(__doc__)
    p.add_argument("--historic-turns",type=Path,required=True)
    p.add_argument("--turn-output",type=Path,required=True)
    a=p.parse_args()
    try:
        src=source_inputs(a.repo,a.exact_h26,a.archive,a.modules,a.candidate)
        summary,files=run(src,a.output,a.historic_turns)
        publish(a.turn_output,files)
        print(canonical(summary).decode())
    except (ValueError,OSError,KeyError,IndexError) as e:
        p.exit(2,f"BLOCKED: {e}\n")


if __name__=="__main__":
    main()
