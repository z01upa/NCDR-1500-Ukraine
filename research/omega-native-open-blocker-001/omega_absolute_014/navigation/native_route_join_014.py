#!/usr/bin/env python3
"""Read-only original typed route-history -> stock solution rows, component only.

Uses bounded caller-owned numerical records, not an OS/provider or an allocator
surrogate. No complete RouteCalculation, PC changes to OEM code, or road policy
claims. Original map coordinates, rows, media, and modules are not published.
"""
from __future__ import annotations

from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import struct
import subprocess
import sys

BASE = "288cf80cd6c202a3af82839ab9ba3f97dd750842"
TREE = Path("research/omega-native-open-blocker-001")
DEP = TREE / "omega_absolute_013/navigation/native_indexed_frontier_013.py"
DEP_SHA = "4008e6001c74eb1de404a0304b9f94908d3006f1d0199e7ae35b368554fded3b"
SCHEMA = "omega014-native-route-join-v1"
NO_GO = "BLOCKER 001 / NO_GO"
REVERSE_MATCH = (0x01071FA8, 0x010720D2)
GOAL_JOIN = (0x01071E82, 0x01071F38)
GOAL_INSERT = (0x010720D4, 0x01072102)
ROWS = (0x01072246, 0x010723E8)
ROW_STOP = 0x010723EA
ROW_SIZE = 12
ROW, GOAL, GOAL_SPACE = 0x17808000, 0x17809000, 0x1780A000
ROW_FILL = b"\xa5"
GUARD = b"\x77\x3a\xc4\x12" * 4
NODE = 0x44
TABLE = 0x010F77C0
G = 0x0c


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def u32(data, off=0):
    return struct.unpack_from("<I", data, off)[0]


def u16(data, off=0):
    return struct.unpack_from("<H", data, off)[0]


def w32(value):
    return struct.pack("<I", value)


def typed(data, off=0x18):
    return struct.unpack_from("<iih", data, off)


def side_at(data):
    return (u16(data, 0x24) >> 6) & 1


def load_013(repo):
    source = (repo / DEP).read_bytes()
    need(digest(source) == DEP_SHA, "wrong immutable OMEGA 013 numerical helper")
    spec = spec_from_file_location("_omega014_prior", repo / DEP)
    mod = module_from_spec(spec)
    sys.modules[spec.name] = mod
    exec(compile(source, str(repo / DEP), "exec"), vars(mod))
    return mod


def stock_bindings(n):
    """Relate measured slices to the normal solver and segment writer."""
    import pypcode
    ctx = pypcode.Context("SuperH4:LE:32:default")
    expect = {
        0x01071E64: ("bsr", "0x1071fa8"),  # normal opposite solver lookup
        0x01071E9E: ("mov.l", "r12,@r11"),
        0x01071EF8: ("mov.l", "r12,@r11"),
        0x01071F36: ("add", "r7,r6"),
        0x01071F38: ("mov.l", "r6,@(0x8,r11)"),
        0x01071F8A: ("bsr", "0x10720d4"),  # normal goal list insertion
        0x010720A4: ("tst", "r1,r5"),
        0x010720E4: ("cmp/hi", "r2,r3"),
        0x01072174: ("bsr", "0x10721b0"),
        0x0107218E: ("bsr", "0x10721b0"),
        0x010723A2: ("mov.l", "r5,@r10"),
        0x010723A8: ("mov.w", "r0,@(0x4,r10)"),
        0x010723AC: ("mov.l", "r1,@(0x8,r10)"),
        0x010723B6: ("mov.l", "@r8,r8"),
    }
    for at, op in expect.items():
        word = n.nav[at-0xfd1000:at-0xfd1000+2]
        inst = ctx.disassemble(word, base_address=at, max_instructions=1).instructions[0]
        need((inst.mnem.lower(), inst.body.replace(" ", "").lower()) == op,
             f"wrong unchanged navigation solution binding {at:#x}")
    for literal, value in ((0x01072234, 0x00ff88b0), (0x01072238, TABLE),
                           (0x01072018, 0x01041ee4), (0x010723DC, 0x01041fe8),
                           (0x010723E0, 0x01019794)):
        need(u32(n.nav, literal-0xfd1000) == value, "wrong stock solution dependency")
    return {
        "opposite_match": "0x01071FA8..0x010720D2",
        "goal_wing_trim_and_score": "0x01071E82..0x01071F38",
        "goal_sorted_list": "0x010720D4..0x01072102",
        "predecessor_row_stores": "0x01072246..0x010723E8",
        "unexecuted_goal_object_allocator": "0x01041EE4",
        "unexecuted_segment_buffer_allocator": "0x01041FE8",
        "unexecuted_foreign_provider_helper": "0x01019794",
    }


def parent_chain(nodes, head):
    """Independent bounded oracle over actual predecessor words."""
    seen = []
    while head:
        need(head in nodes and head not in seen and len(seen) < 16,
             "outside owned acyclic local history")
        need(len(nodes[head]) == NODE, "wrong route node record size")
        seen.append(head)
        head = u32(nodes[head])
    return seen


def opposite_oracle(nodes, query, candidate):
    q, c = nodes[query], nodes[candidate]
    return (side_at(q) != side_at(c) and typed(q) == typed(nodes[u32(c)])
            and typed(nodes[u32(q)]) == typed(c) and not (u16(c, 0x24) & 0x80))


def solution_match(n, v13, idx, query):
    """Separate solution-stage reverse lookup, not candidate admission."""
    nodes = dict(idx.nodes)
    current = nodes[query]
    parent = nodes[u32(current)]
    scalar = v13.selector(typed(parent), typed(current), side_at(current))
    slot = scalar % idx.count
    chain = idx.chain(slot)
    expected = [a for a in chain if opposite_oracle(nodes, query, a)]
    need(len(expected) <= 1, "ambiguous held reverse-history witness")
    def setup(v):
        v.put(TABLE, idx.header + GUARD)
        v.put(v13.BUCKET, idx.table + GUARD)
        for a, row in nodes.items():
            v.put(a, row + GUARD)
    watched = ((TABLE,TABLE+len(idx.header)+16,"solution index header"),
               (v13.BUCKET,v13.BUCKET+len(idx.table),"solution index buckets"),
               *((a,a+NODE+16,"original-facing history") for a in nodes))
    _,vm,ev = n.leaf(b"", REVERSE_MATCH, {"r4":query}, 0, setup=setup,
                    allowed=v13.DIV,budget=1500,watch=watched)
    hit = vm.regs()["r0"]
    need(hit == (expected or [0])[0] and
         vm.read(TABLE,len(idx.header)+16) == idx.header+GUARD and
         vm.read(v13.BUCKET,len(idx.table)+16) == idx.table+GUARD and
         all(vm.read(a,NODE+16)==b+GUARD for a,b in nodes.items()) and
         not any(e["kind"]=="WRITE" for e in ev), "stock solver lookup differs")
    bucket_reads = [e["addr"] for e in ev if e["kind"]=="READ"
                    and e["provenance"]==["solution index buckets"]]
    need(bucket_reads == [v13.BUCKET+4*slot], "wrong actual solver bucket provenance")
    return hit, {"bucket_positions_checked":len(chain),"stock_instructions":vm.steps,
                 "returned_reverse_history":bool(hit)}


def form_goal(n, nodes, query, match):
    """Exact goal record *after* real numerical matching, before context writes."""
    need(opposite_oracle(nodes, query, match), "different original typed edge at join")
    side = side_at(nodes[query])
    fw, rv = (match,query) if side else (query,match)
    p = u32(nodes[fw])
    want_cost = u32(nodes[fw],G)+u32(nodes[rv],G)
    need(want_cost < 0xffffffff, "unqualified numeric goal score")
    need(p in nodes, "forward history missing parent")
    wanted = [p if u32(nodes[p]) else 0, rv, want_cost]
    def setup(v):
        v.put(GOAL, bytes(28)+GUARD)
        for a, row in nodes.items():
            v.put(a, row+GUARD)
    _,vm,ev = n.leaf(b"", GOAL_JOIN, {"r8":query,"r10":match,"r11":GOAL,"r12":side,"r9":1},
                    0, stop=0x01071F3A, setup=setup, budget=100, watch=(
                        (GOAL,GOAL+28+16,"bounded goal record"),))
    goal=vm.read(GOAL,28)
    need(goal == struct.pack("<III",*wanted)+bytes(16) and vm.read(GOAL+28,16)==GUARD and
         all(vm.read(a,NODE+16)==b+GUARD for a,b in nodes.items()) and
         {a["addr"] for a in ev if a["kind"]=="WRITE"}=={GOAL,GOAL+4,GOAL+8},
         "stock goal trim/sum/writes differ")
    return goal,vm.steps


def wing_oracle(nodes, head, side):
    need(side in (0,1),"bad solution wing side")
    ph=parent_chain(nodes,head)
    need(len(ph)>=2,"solution wing does not reach a sentinel")
    if side:
        pairs=[(nodes[b],nodes[a]) for a,b in zip(ph,ph[1:])]
        return [(u32(end,0x14),u16(source,0x24)>>8,u32(source,0x28)) for end,source in pairs]
    ordered=list(reversed(ph))
    return [(u32(nodes[ordered[0]],0x14),0,u32(nodes[ordered[1]],0x28)),
            *((u32(nodes[a],0x14),u16(nodes[a],0x24)>>8,u32(nodes[a],0x28)) for a in ordered[1:])]


def walk_wing(n, nodes, head, side):
    """Actual row writes of original local S4 only; stop before finalization."""
    oracle=wing_oracle(nodes,head,side)
    size=len(oracle)*ROW_SIZE
    need(all(0 <= k < 0xfffffffe for k, _, _ in oracle), "external original key needs actual provider")
    def setup(v):
        for a, row in nodes.items():
            v.put(a,row+GUARD)
        v.put(ROW-16,GUARD+ROW_FILL*size+GUARD)
        v.put(n.STACK+0x18,w32(1 if side else 0xffffffff))
    _,vm,ev=n.leaf(b"", ROWS, {"r8":head,"r9":side,"r10":ROW if side else ROW+size-ROW_SIZE,
                             "r11":len(oracle),"r13":1-side},
                   0, stop=ROW_STOP,setup=setup,budget=500,watch=(
                       (ROW-16,ROW+size+16,"bounded solution rows"),))
    raw=vm.read(ROW,size)
    wanted=b"".join(struct.pack("<IH", k,f)+ROW_FILL*2+w32(t) for k,f,t in oracle)
    order = (range(len(oracle)) if side else range(len(oracle)-1,-1,-1))
    stores=[(e["addr"],e["size"]) for e in ev if e["kind"]=="WRITE"]
    need(raw == wanted and
         vm.read(ROW-16,16)==vm.read(ROW+size,16)==GUARD and
         all(vm.read(a,NODE+16)==b+GUARD for a,b in nodes.items()) and
         stores == [(ROW+i*12+off,sz) for i in order for off,sz in ((0,4),(4,2),(8,4))] and
         vm.regs()["r11"]==0,
         "stock counted predecessor row writes differ from original local chain")
    return list(struct.iter_unpack("<IH2xI",raw)),{"row_count":len(oracle),
        "store_count":len(stores),"stock_instructions":vm.steps,"rows_sha256":digest(raw)}


def sorted_goals(n, goals):
    """Independently compare actual goal list ordering, including equal scores."""
    box = bytes(0x64)
    nodes={}
    order=[]
    steps=[]
    for label, goal in goals:
        ptr=GOAL_SPACE+0x40*(len(nodes)+1)
        nodes[ptr]=goal
        def setup(v):
            v.put(TABLE,box+GUARD)
            for a,row in nodes.items():
                v.put(a,row+GUARD)
        expected=sorted([*order,(label,ptr)],key=lambda p:u32(nodes[p[1]],8))
        _,vm,ev=n.leaf(b"",GOAL_INSERT,{"r4":ptr},0,setup=setup,budget=200,
                       watch=((TABLE,TABLE+len(box)+16,"bounded goal list header"),))
        current=vm.read(TABLE,len(box))
        q=u32(current,0x60)
        need(current[:0x60]==box[:0x60] and vm.regs()["r0"]==0 and
             vm.read(TABLE+len(box),16)==GUARD and
             [e["addr"] for e in ev if e["kind"]=="WRITE"]==
                ([] if order and expected[0][1]==order[0][1] else [TABLE+0x60]),
             "stock candidate goal header differs")
        for i,(_lbl,a) in enumerate(expected):
            old=nodes[a]
            after=vm.read(a,len(old))
            nextp=expected[i+1][1] if i+1<len(expected) else 0
            need(q==a and after==old[:12]+w32(nextp)+old[16:]
                 and vm.read(a+len(old),16)==GUARD,
                 "stock goal list not ascending, stable or bounded")
            q=u32(after,12)
            nodes[a]=after
        need(q==0,"stock goal list escaped bounded ownership")
        order=expected
        box=current
        steps.append(vm.steps)
    picks=[[label,u32(nodes[p],8)] for label,p in order]
    need(len({x[1] for x in picks})<len(picks),"missing real equal-goal-score control")
    return {"final_label_score_order":picks,"insertions":len(goals),
            "stock_instructions_per_insert":steps,"stable_at_equal_score":True}


# Named exact original controls are tiny untouched geometric chains. IDs alone
# are not trusted: every typed endpoint, S4 slot and original cost is rechecked.
FIXTURES = (
    (93, (138,169,199,212,214,223), (112,331,330,347,124), (140,329), (0,3)),
    (90, (3,33,55,87,108,151), (147,144,138,133,131), (12,153), (1,)),
)


def verify_chain(pg, heads, edges):
    need(len(heads)==len(edges)+1 and len(set(heads))==len(heads) and
         len(set(edges))==len(edges), "not a distinct bounded path fixture")
    for a,b,e in zip(heads,heads[1:],edges,strict=False):
        source=pg.heads[a][pg.slot(a,e)]
        sink=pg.heads[b][pg.slot(b,e)]
        need(pg.local_far(source)==b and pg.local_far(sink)==a and source[1]!=sink[1] and
             pg.ends_at(e,source[1])[2]==pg.local[a] and pg.ends_at(e,sink[1])[2]==pg.local[b],
             "S4/S5 topology or full endpoint mismatch")


def controls(prior, v13, old, rt, choice, mode):
    parcel, heads, edges, (before, incoming), _=choice
    pg=rt.page(parcel)
    n=rt.n
    verify_chain(pg,(before,*heads),(incoming,*edges))
    expected_costs=[]
    gate_receipts=[]
    last=before
    prev_edge=incoming
    for a,b,e in zip(heads,heads[1:],edges,strict=False):
        parent,_=old.actual_predecessor(rt,pg,last,a,prev_edge,mode)
        slot=pg.slot(a,e)
        cut,check=old.one_cut(rt,pg,a,mode,parent,slot,prev_edge)
        need(cut and check["native_gate_passed"] and u32(cut,4)==parcel<<12|b and
             typed(cut,0x0c)==pg.local[b], "original forward local gate did not qualify fixture")
        f,_,_,_,length=pg.edges[e]
        expected=old.predicted_cost(f,length,*n.tables[mode][1:])[1]
        need(u32(cut,0x28)==expected,"original candidate and numerical cost oracle differ")
        expected_costs.append(expected)
        gate_receipts.append(digest(cut))
        last,prev_edge=a,e
    q=prior.Frontier(n)
    index=v13.NativeIndex(n,q.nodes)
    split=2
    def history(seq, series, starts, side):
        start_raw=v13.raw_candidate(prior,old,rt,pg,starts[0],pg.slot(starts[0],starts[1]),
                                    mode,side)
        need((u32(start_raw,4),typed(start_raw,0x0c))==(parcel<<12|seq[0],pg.local[seq[0]]),
             "original typed root boundary not proven")
        root,_=prior.node_from_native(n,start_raw)
        parent=q.add_node(v13.mark_direction(n,root,side))
        rows=[]
        for a,b,e in zip(seq,seq[1:],series,strict=False):
            data=v13.raw_candidate(prior,old,rt,pg,a,pg.slot(a,e),mode,side)
            f,_,_,_,length=pg.edges[e]
            expected=old.predicted_cost(f,length,*n.tables[mode][1:])[1]
            need(u32(data)==parcel<<12|e and (u32(data,4),typed(data,0x0c))==
                 (parcel<<12|b,pg.local[b]) and u32(data,0x28)==expected,
                 "opposite arm projection changed typed source identity or ordinary numeric weight")
            own,_=prior.node_from_native(n,data)
            previous=q.nodes[parent]
            prevptr=u32(previous)
            if prevptr:
                meta,_=prior.stock_meta(n,previous,q.nodes[prevptr])
                g,_=prior.add_parent_cost(n,meta,expected)
            else:
                need(u32(previous,G)==0,"stock root no longer an ordinary zero-origin seed")
                g=expected
            raw,_=prior.stock_link(n,own,parent,g)
            parent=q.add_node(v13.mark_direction(n,raw,side))
            index.mutate(parent)
            rows.append([digest(data),g])
        return parent,rows
    fw,fw_rows=history(heads[:split+2], edges[:split+1], (before,incoming),0)
    rv,rv_rows=history(tuple(reversed(heads[split:])), tuple(reversed(edges[split:])),
                       (heads[-2],edges[-1]),1)
    need(len(fw_rows)==len(rv_rows)==3,"missing original bidirectional histories")
    fw_match,fm=solution_match(n,v13,index,fw)
    rv_match,rm=solution_match(n,v13,index,rv)
    need(fw_match==rv and rv_match==fw,"actual solver did not match both original perspectives")
    gold,steps=form_goal(n,q.nodes,fw,fw_match)
    other,other_steps=form_goal(n,q.nodes,rv,rv_match)
    need(other==gold,"opposite real perspectives did not write byte-identical typed goal")
    predicted_cost=sum(expected_costs)+expected_costs[split]
    need(u32(gold,8)==predicted_cost,
         "raw score does not reproduce original compared numerical wings")
    goal_front,goal_back=u32(gold),u32(gold,4)
    forward,a=walk_wing(n,q.nodes,goal_front,0)
    reverse,b=walk_wing(n,q.nodes,goal_back,1)
    joined=forward+reverse
    need([k for k,_,_ in joined]==[parcel<<12|j for j in heads],
         "stock row roots, seam, or endpoint order disagrees with independent S4 chain")
    # Reverse geometry with the *same* side is a controlled semantic negative:
    # the original matching halves and typed values are untouched. The stock
    # flag writer, not a binary/policy patch, sets that caller-owned test bit.
    def narrow_index(witness, side=None):
        # Detach this exact original node in a private copy by the stock
        # unlink operation, rather than erasing/inventing its link word.
        full=v13.NativeIndex(n,dict(q.nodes),count=index.count)
        full.table=index.table
        full.mutate(witness,remove=True)
        if side is not None:
            full.nodes[witness]=v13.mark_direction(n,full.nodes[witness],side)
        narrow=v13.NativeIndex(n,full.nodes,count=1)
        narrow.mutate(witness)
        return narrow
    wrong=narrow_index(rv,0)
    denied,same_report=solution_match(n,v13,wrong,fw)
    need(not denied,"same-direction reversed geometry created a stock solution")
    absent=narrow_index(u32(q.nodes[rv]))
    denied,absent_report=solution_match(n,v13,absent,fw)
    need(not denied,"wrong original opposite edge created a stock solution")
    return {
        "parcel":parcel, "mode":mode, "original_parcel_sha256":digest(pg.raw),
        "verified_original_edges":len(edges),"actual_forward_local_gate_count":len(gate_receipts),
        "native_forward_and_reverse_index_writes":len(index.log),
        "original_forward_gate_records_sha256":digest(canonical(gate_receipts)),
        "native_linked_original_wing_inputs_sha256":digest(canonical([fw_rows,rv_rows])),
        "solution_match_both_perspectives":[fm,rm],
        "solution_goal_native_instructions":[steps,other_steps],
        "reverse_and_forward_perspectives_same_goal_bytes":True,
        "stock_raw_solution_score":u32(gold,8),
        "independent_joined_simple_chain_local_score":sum(expected_costs),
        "shared_edge_numeric_contribution_in_both_wing_g_values":expected_costs[split],
        "solution_wing_verified_row_writes":[a,b],
        "original_typed_seam_and_order_match":True,
        "control_motion_policy_claim":False,
        "same_side_and_wrong_edge_native_negative":[same_report,absent_report],
    }, gold


def run(repo, modules, original):
    head=subprocess.check_output(["git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"],
                                 text=True,timeout=30).strip()
    need(head==BASE,"wrong exact OMEGA 013 base commit")
    v13=load_013(repo)
    p=v13.load_012(repo)
    o=p.load_previous(repo)
    rt=o.Runtime(repo,modules,original)
    bindings=stock_bindings(rt.n)
    reports=[]
    sorted_inputs=[]
    for fixture in FIXTURES:
        for mode in fixture[-1]:
            rec,goal=controls(p,v13,o,rt,fixture,mode)
            label=f"{fixture[0]}:{mode}"
            reports.append(rec)
            sorted_inputs.append((label,goal))
    high=max(sorted_inputs,key=lambda x:u32(x[1],8))
    low=min(sorted_inputs,key=lambda x:u32(x[1],8))
    need(u32(high[1],8)>u32(low[1],8),"missing independent goal order comparison")
    order_inputs=[high,*[x for x in sorted_inputs if x is not high],(high[0]+":same-goal-control",high[1])]
    goal_order=sorted_goals(rt.n,order_inputs)
    return {
        "schema":SCHEMA,"base_commit":BASE,"release":NO_GO,"gates_promoted":[],
        "original_BeNeLux_iso_sha256":rt.original_sha,"original_MP0_sha256":digest(rt.mp0),
        "prior_navigation_dependency_sha256":DEP_SHA,"stock_fingerprints":rt.n.stock_fingerprints,
        "stock_function_bindings":bindings,
        "original_two_wing_controls":reports,"original_goal_list_order_control":goal_order,
        "native_SetDestination_or_RouteCalculation":False,
        "native_approved_road_permissions":False,"native_full_search_or_solution_finalization":False,
        "scope":"Known locally connected original histories, stock numeric solve match, resulting goal order, "
                "and actual typed row writes. No fabricated services, global routing policy, live allocator, "
                "provider, interparcel resolver, final route, maneuver, or physical test."
    }


def main():
    p=ArgumentParser(description=__doc__)
    for key in ("repo","modules","original"):
        p.add_argument("--"+key, type=Path, required=True)
    a=p.parse_args()
    try:
        print(json.dumps(run(a.repo,a.modules,a.original),sort_keys=True,indent=2))
    except (OSError, ValueError, KeyError, IndexError, struct.error, subprocess.SubprocessError) as ex:
        p.exit(2,f"OMEGA 014 NAV HOLD: {ex}\n")


if __name__=="__main__":
    main()
