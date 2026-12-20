#!/usr/bin/env python3
"""Same-mode, same-endpoint original local goal ordering and route-record handoff.

Pinned ordinary route code and unchanged original data only. The experiment
does not allocate a native object, simulate a provider, or export a route.
"""
from __future__ import annotations

from argparse import ArgumentParser
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import struct
import subprocess
import sys

BASE = "1d0c3bd4f7d58ca0e9b35afd0eaf8d378a296880"
TREE = Path("research/omega-native-open-blocker-001")
PARENT = TREE / "omega_absolute_015/navigation/native_route_finalize_015.py"
PARENT_HASH = "edd0b251501b7808e5df2c238df8ccba84c4c3cabda159dbdc7a080362192dc0"
SCHEMA = "omega016-native-goal-encounter-v1"
NO_GO = "BLOCKER 001 / NO_GO"
PR_COMPARATOR = "https://github.com/z01upa/NCDR-1500-Ukraine/pull/3#issuecomment-7887219653"

PAGE, MODE = 93, 0
BEFORE, AFTER = (10, 370), (38, 391)
ROUTES = {
    "A": ((7, 26, 35, 44, 67, 36, 39, 32), (139, 371, 365, 137, 373, 383, 154)),
    "B": ((7, 26, 35, 44, 67, 36, 39, 46, 32), (139, 371, 365, 137, 373, 383, 385, 386)),
}
PLANS = (("A-middle", "A", 3), ("B-late", "B", 5), ("A-late", "A", 5), ("A-equal", "A", 4))
EXPECTED_NUMERIC = {
    "A-middle": (62, 10, 72),
    "B-late": (63, 2, 65),
    "A-late": (62, 2, 64),
    "A-equal": (62, 10, 72),
}
COPY_START, COPY_ONLY_END, COPY_STOP = 0x01072156, 0x01072172, 0x01072174
ROW_FMT = struct.Struct("<IH2xI")
GOAL, RESULT, RESULT_SIZE = 0x17809000, 0x17808400, 0x28
HALT_PROVIDER = 0x00FFB7FC
COUNT_OFF, SCORE_OFF = 0x0C, 0x20
GUARD = b"\x56\x3a\xc9\xed"*4
FILL = b"\xa5"


def need(ok, text):
    if not ok:
        raise ValueError(text)


def digest(raw):
    return sha256(raw).hexdigest()


def canonical(object_):
    return json.dumps(object_, sort_keys=True, separators=(",", ":")).encode()


def u32(raw, off=0):
    return struct.unpack_from("<I", raw, off)[0]


def put32(raw, off, value):
    return raw[:off] + struct.pack("<I", value) + raw[off+4:]


def overlap_oracle(contributions, meeting):
    """Only an additive comparator over numeric edge contributions, not a finalizer."""
    need(isinstance(contributions, (tuple, list)) and 4 <= len(contributions) <= 8 and
         all(type(x) is int and 0 < x <= 66535 for x in contributions), "unsupported finite numeric chain")
    need(type(meeting) is int and 2 <= meeting <= len(contributions)-2,
         "the control must retain both route wings")
    once = sum(contributions)
    return once, contributions[meeting], once + contributions[meeting]


def check_base(repo):
    s = subprocess.check_output(["git", "--no-replace-objects", "-C", str(repo), "rev-parse", "HEAD"],
                                text=True, timeout=30).strip()
    need(s == BASE, "wrong exact OMEGA 015 base commit")


def load_parent(repo):
    path = repo / PARENT
    body = path.read_bytes()
    need(digest(body) == PARENT_HASH, "wrong exact OMEGA 015 route helper")
    spec = spec_from_file_location("_omega016_pinned_nav", path)
    module = module_from_spec(spec)
    sys.modules[spec.name] = module
    exec(compile(body, str(path), "exec"), vars(module))
    return module


def extract_anchors(n, prev, join):
    import pypcode
    ctx = pypcode.Context("SuperH4:LE:32:default")
    linkage = join.stock_bindings(n)
    linkage.update(prev.anchors(n))
    for addr, expect in {
        0x01072156: ("mov.l", "@(0x8,r8),r3"),
        0x01072158: ("mov.l", "r3,@(0x20,r9)"),
        0x01072162: ("mov.l", "@(0x4,r8),r2"),
        0x01072174: ("bsr", "0x10721b0"),
        0x01072176: ("mov", "r9,r4"),
        0x01072188: ("mov.l", "@(0x4,r8),r5"),
        0x0107218e: ("bsr", "0x10721b0"),
    }.items():
        ins = ctx.disassemble(n.nav[addr-0xfd1000:addr-0xfd1000+2],
                              base_address=addr,max_instructions=1).instructions[0]
        need((ins.mnem.lower(), ins.body.replace(" ", "").lower()) == expect, "wrong goal-copy native linkage")
    linkage["post_object_allocation_copy_numeric_slice"] = "0x01072156..0x01072172"
    linkage["copied_goal_score_offset"] = "+0x08 -> +0x20"
    linkage["numeric_copy_ends_before_first_wing_call"] = "0x01072174"
    return linkage


def check_original(older, join, rt, page, route, mode):
    heads, edges = route
    first, inc = BEFORE
    last, out = AFTER
    join.verify_chain(page, (first, *heads, last), (inc, *edges, out))
    costs, passed = [], []
    prior_at, prior_e = first, inc
    for a,b,e in zip(heads[:-1], heads[1:], edges, strict=True):
        source,_ = older.actual_predecessor(rt, page, prior_at, a, prior_e, mode)
        result, check = older.one_cut(rt, page, a, mode, source, page.slot(a,e), prior_e)
        flags,*_,length = page.edges[e]
        cost = older.predicted_cost(flags,length,*rt.n.tables[mode][1:])[1]
        need(result is not None and check["native_gate_passed"] and
             u32(result) == (page.p<<12|e) and u32(result,4) == (page.p<<12|b) and
             older.typed(result,0x0c) == page.local[b] and u32(result,0x28) == cost,
             "edge or cost did not pass original bound local filter")
        costs.append(cost)
        passed.append(digest(result))
        prior_at,prior_e = a,e
    return tuple(costs), digest(canonical(passed))


def native_history(fr, idx, older, join, rt, page, mode, q, index, hs, es, root_seed, side, weights):
    root, inc = root_seed
    raw = idx.raw_candidate(fr,older,rt,page,root,page.slot(root,inc),mode,side)
    need(u32(raw,4) == page.p<<12|hs[0] and join.typed(raw,0xc) == page.local[hs[0]],
         "root projection lost verified original typed endpoint")
    node,_ = fr.node_from_native(rt.n,raw)
    head = q.add_node(idx.mark_direction(rt.n,node,side))
    native_score_records = []
    for at,far,e,w in zip(hs[:-1],hs[1:],es,weights,strict=True):
        payload = idx.raw_candidate(fr,older,rt,page,at,page.slot(at,e),mode,side)
        need(u32(payload) == page.p<<12|e and u32(payload,4) == page.p<<12|far and
             join.typed(payload,0xc) == page.local[far] and u32(payload,0x28) == w,
             "native history failed a typed projection or numeric cost")
        piece,_ = fr.node_from_native(rt.n,payload)
        parent = q.nodes[head]
        if u32(parent):
            meta,_ = fr.stock_meta(rt.n,parent,q.nodes[u32(parent)])
            total,_ = fr.add_parent_cost(rt.n,meta,w)
        else:
            need(u32(parent,0xc)==0, "root did not retain detached zero score")
            total = w
        native_score_records.append([digest(payload),total])
        attached,_ = fr.stock_link(rt.n,piece,head,total)
        head = q.add_node(idx.mark_direction(rt.n,attached,side))
        index.mutate(head)
    return head, digest(canonical(native_score_records))


def goal_copy(n, goal):
    """Execute caller-owned post-allocation numerical slice, not the allocator."""
    need(len(goal)==28 and 0 < u32(goal,8) < 0xffffffff and u32(goal,0) and u32(goal,4),
         "requires a real bounded two-wing goal record")
    result = bytearray(FILL*RESULT_SIZE)
    result[COUNT_OFF:COUNT_OFF+4] = bytes(4)
    result[0x16] = result[0x1e] = 0xa4
    result[0x24:0x28] = bytes(4)
    initial = bytes(result)

    def setup(vm):
        vm.put(GOAL,goal+GUARD)
        vm.put(RESULT,initial+GUARD)

    _,vm,log = n.leaf(b"", (COPY_START,COPY_ONLY_END), {"r8":GOAL,"r9":RESULT},0,
                      stop=COPY_STOP,setup=setup,budget=28,watch=(
                      (GOAL,GOAL+len(goal)+16,"owned goal"),
                      (RESULT,RESULT+RESULT_SIZE+16,"owned route result")))
    actual=vm.read(RESULT,RESULT_SIZE)
    need(actual==put32(initial,SCORE_OFF,u32(goal,8)) and
         vm.read(RESULT+RESULT_SIZE,16)==GUARD and vm.read(GOAL,len(goal)+16)==goal+GUARD,
         "stock raw score transfer escaped field or modified source")
    need([(z["addr"],z["size"],z["value"]) for z in log if z["kind"]=="WRITE"]==
         [(RESULT+SCORE_OFF,4,u32(goal,8))], "stock goal score transfer did not write one observed word")
    need(tuple(vm.val(vm.ctx.registers[f"r{i}"]) for i in (5,6,7,9))==
         (u32(goal),0,0,RESULT),"stock call prefix did not select first owned wing")
    return actual,vm.steps


def retained_wing(prev, join, n, nodes, head, side, capacity, current):
    """Carry the actual prior numeric object. Each caller slice is still detached."""
    oracle = join.wing_oracle(nodes,head,side)
    nrows = len(oracle)
    row, window, table = prev.ROW, prev.WINDOW, prev.WINDOW_TABLE
    kept, discarded, spare = prev.pairs_guarded(row,capacity,nrows,side)
    need(all(0 <= k < 0xfffffffe for k,_,_ in oracle), "this endpoint requires a live resolving provider")
    chunk_size = capacity*ROW_FMT.size
    start = kept-row
    rows_binary = b"".join(struct.pack("<IH",k,f)+FILL*2+struct.pack("<I",t) for k,f,t in oracle)
    expected_buffer = FILL*start+rows_binary+FILL*(chunk_size-start-len(rows_binary))
    original_window = struct.pack("<III",0,row,capacity)
    expected_window = struct.pack("<III",0,kept,nrows)
    old_table = FILL*prev.TABLE_MEM_LEN
    expected_table = old_table[:0x34]+struct.pack("<II",discarded,spare)+old_table[0x3c:]
    last, latest = join.parent_chain(nodes,head)[-2:]
    end_node=nodes[last]
    key=u32(nodes[latest] if side else end_node,0x14)
    want = bytearray(put32(current,COUNT_OFF,u32(current,COUNT_OFF)+nrows))
    field=(0x18 if side else 0x10)
    want[field+5] = 2 if join.u16(end_node,0x24)&0x800 else 1
    want[field+6] |= 1

    def setup(vm):
        for a,b in nodes.items():
            vm.put(a,b+GUARD)
        vm.put(row-16,GUARD+FILL*chunk_size+GUARD)
        vm.put(RESULT,current+GUARD)
        vm.put(window,original_window+GUARD)
        vm.put(table,old_table+GUARD)
        vm.put(n.STACK+0x18,struct.pack("<I",1 if side else 0xffffffff))
        vm.put(n.STACK+0x24,struct.pack("<I",window))

    _,vm,log=n.leaf(b"",prev.ROWS,{"r8":head,"r9":side,"r10":row if side else row+chunk_size-ROW_FMT.size,
                                  "r11":capacity,"r12":RESULT,"r13":1-side},0,stop=HALT_PROVIDER,
                    allowed=(prev.TRIM,prev.ENDPOINT,prev.PROVIDER_PREFIX),setup=setup,budget=900,
                    watch=((row-16,row+chunk_size+16,"retained numeric rows"),
                           (RESULT,RESULT+RESULT_SIZE+16,"owned route result"),
                           (window,window+len(original_window)+16,"owned chunk descriptor"),
                           (table,table+len(old_table)+16,"numeric trim output")))
    out=vm.read(RESULT,RESULT_SIZE)
    need(out==bytes(want) and vm.read(RESULT+RESULT_SIZE,16)==GUARD and
         vm.read(row-16,chunk_size+32)==GUARD+expected_buffer+GUARD and
         vm.read(window,len(original_window)+16)==expected_window+GUARD and
         vm.read(table,len(old_table)+16)==expected_table+GUARD and
         all(vm.read(a,len(b)+16)==b+GUARD for a,b in nodes.items()),
         "stock ordered rows / paired endpoint state or guards differ")
    i=start//ROW_FMT.size
    order=range(i,i+nrows) if side else range(i+nrows-1,i-1,-1)
    stores=[(z["addr"],z["size"]) for z in log if z["kind"]=="WRITE" and
            z["provenance"]==["retained numeric rows"]]
    need(stores==[(row+j*ROW_FMT.size+f,s) for j in order for f,s in ((0,4),(4,2),(8,4))],
         "native row write attribution differs")
    regs=vm.regs()
    need((regs["r4"],regs["r8"],regs["r0"],vm.val(vm.ctx.registers["r13"]))==
         (key,key,0x0101213c,side),"native endpoint no longer reaches the unexecuted provider prerequisite")
    return out,rows_binary,{"rows":nrows,"unused_capacity":spare,"stores":len(stores),
                            "count_after":u32(out,COUNT_OFF),"score_field_at_cut":u32(out,SCORE_OFF),
                            "endpoint_marker":out[field+5],"steps":vm.steps,
                            "stopped_before_provider_prerequisite":True}


def run_case(prev,join,fr,idx,older,rt,page,route,costs,entry,mode):
    label,variant,meeting=entry
    heads,edges=route
    expected = overlap_oracle(costs,meeting)
    n=rt.n
    bank=fr.Frontier(n)
    index=idx.NativeIndex(n,bank.nodes)
    front,fs=native_history(fr,idx,older,join,rt,page,mode,bank,index,heads[:meeting+2],edges[:meeting+1],
                            BEFORE,0,costs[:meeting+1])
    back,bs=native_history(fr,idx,older,join,rt,page,mode,bank,index,tuple(reversed(heads[meeting:])),
                           tuple(reversed(edges[meeting:])),AFTER,1,tuple(reversed(costs[meeting:])))
    # Actual native lookup and cost/trim from both arrival-side perspectives.
    a,ac=join.solution_match(n,idx,index,front)
    b,bc=join.solution_match(n,idx,index,back)
    need((a,b)==(back,front),"stock opposite witnesses did not match")
    goal,s=join.form_goal(n,bank.nodes,front,a)
    reverse_goal,t=join.form_goal(n,bank.nodes,back,b)
    need(goal==reverse_goal and u32(goal,8)==expected[2],"actual stock raw sum or match differs")
    copied,steps=goal_copy(n,goal)
    active=copied
    arms,readback=[],[]
    for which,extra in enumerate((2,1)):
        pointer=u32(goal,4*which)
        count=len(join.wing_oracle(bank.nodes,pointer,which))
        active,raw,receipt=retained_wing(prev,join,n,bank.nodes,pointer,which,count+extra,active)
        arms.append(receipt)
        readback.append(raw)
    raw=b"".join(readback)
    need(tuple(a[0] for a in ROW_FMT.iter_unpack(raw)) == tuple(page.p<<12|j for j in heads) and
         u32(active,COUNT_OFF)==len(heads) and u32(active,SCORE_OFF)==u32(goal,8),
         "stock cut result did not retain both endpoints, ordered typed heads and raw score")
    # The key sequence alone misses a real structural difference. At any
    # noninitial S4 row the 3-bit arm slot in the retained low word comes
    # from the departure endpoint of the corresponding *search* wing.
    decoded=list(ROW_FMT.iter_unpack(raw))
    arm_slots=[]
    for i,_ in enumerate(decoded[1:],1):
        _,bits,metric=decoded[i]
        f,*_,length=page.edges[edges[i-1]]
        side_origin=heads[i-1 if i<=meeting else i]
        slot=page.slot(side_origin,edges[i-1])
        need(((bits>>4)&7)==slot and metric==((older.road_class(f)<<24)|length),
             "retained row slot/metric not attributable to exact physical wing")
        arm_slots.append(slot)
    need(decoded[0][1]==0 and decoded[0][2]==decoded[1][2],
         "initial S4 row did not retain first edge's original metric word")
    strict_path_fingerprint=digest(canonical([(page.p,e,page.local[a],page.local[b])
          for a,b,e in zip(heads[:-1],heads[1:],edges,strict=True)]))
    return goal, raw, {"label":label,"verified_original_slots":arm_slots,"path":variant,"meeting_edge_index":meeting,
                  "original_typed_path_sha256":strict_path_fingerprint,
                  "count_distinct_physical_S5":len(edges),"stored_S5_length_units":sum(page.edges[e][4] for e in edges),
                  "additive_numeric_candidate_comparison":expected[0],"shared_numeric_contribution":expected[1],
                  "native_raw_goal_score":u32(goal,8),"native_result_record_initial_score":u32(copied,SCORE_OFF),
                  "native_result_record_score_through_detached_row_frontier":u32(active,SCORE_OFF),
                  "native_result_record_row_count":u32(active,COUNT_OFF),
                  "stock_goal_copy_steps":steps,"ordered_retained_raw_rows_sha256":digest(raw),
                  "native_meeting_lookups":[ac,bc],"native_join_steps":[s,t],
                  "native_history_sha256s":[fs,bs],"retained_wings":arms,
                  "both_ends_recorded_on_one_host_owned_object":True,
                  "no_live_allocation_or_provider_call":True}


def row_delta(first,second):
    need(len(first)==len(second) and
         [r[0] for r in first]==[r[0] for r in second] and
         [r[2] for r in first]==[r[2] for r in second],
         "differential requires identical ordered keys and original metric words")
    changes=[]
    for index,((_,a,_),(_,b,_)) in enumerate(zip(first,second,strict=True)):
        if a!=b:
            need((a^b)&~0x70==0, "not a pure local arm-ordinal differential")
            changes.append([index,(a>>4)&7,(b>>4)&7])
    return changes


def fork_differential(observed,encoded):
    results = {d["label"]:d for d in observed}
    need(set(results)==set(EXPECTED_NUMERIC) and len(observed)==len(results), "incomplete original fork")
    for k,(unique,shared,raw) in EXPECTED_NUMERIC.items():
        d=results[k]
        need((d["additive_numeric_candidate_comparison"],d["shared_numeric_contribution"],d["native_raw_goal_score"])==
             (unique,shared,raw), "exact original score fixture changed")
    a,b,c,d=(results[label] for label in ("A-middle","B-late","A-late","A-equal"))
    need(a["original_typed_path_sha256"]==c["original_typed_path_sha256"]==d["original_typed_path_sha256"]!=b["original_typed_path_sha256"] and
         (a["stored_S5_length_units"],a["native_result_record_row_count"])==
         (c["stored_S5_length_units"],c["native_result_record_row_count"]),
         "seam change affected independent physical path evidence")
    changes={a_+"__"+b_:row_delta(encoded[a_],encoded[b_]) for a_,b_ in
             (("A-middle","A-late"),("A-middle","A-equal"),("A-late","A-equal"))}
    need(changes=={"A-middle__A-late":[[4,2,0],[5,1,3]],
                   "A-middle__A-equal":[[4,2,0]],"A-late__A-equal":[[5,3,1]]},
         "split-dependent native physical slot differences do not match original S4 arms")
    return {"original_lower_additive_path_can_have_greater_raw_goal": True,
            "same_typed_path_moves_across_competing_candidate_when_seam_moves":True,
            "same_path_has_identical_retained_bytes":False,
            "ordered_typed_S4_keys_and_edge_metric_words_unchanged":True,
            "only_wing_relative_arm_slot_differences_row_slot_before_slot_after":changes,
            "native_raw_goal_order_is_not_demonstrated_final_cost_order":True}


def verify_same_endpoint_domain():
    a_verts,a_edges=ROUTES["A"]
    b_verts,b_edges=ROUTES["B"]
    need(a_verts[0]==b_verts[0] and a_verts[-1]==b_verts[-1] and
         set(a_edges)!=set(b_edges),"the bounded original paths must share endpoints, not all edges")


def run(repo,modules,original):
    check_base(repo)
    prev=load_parent(repo)
    join=prev.load_prior(repo)
    idx=join.load_013(repo)
    fr=idx.load_012(repo)
    older=fr.load_previous(repo)
    rt=older.Runtime(repo,modules,original)
    linkage=extract_anchors(rt.n,prev,join)
    verify_same_endpoint_domain()
    page=rt.page(PAGE)
    qualified={key:check_original(older,join,rt,page,route,MODE) for key,route in ROUTES.items()}
    checks=[]
    goals=[]
    encoded={}
    for plan in PLANS:
        label,w,_=plan
        goal,raw,receipt=run_case(prev,join,fr,idx,older,rt,page,ROUTES[w],qualified[w][0],plan,MODE)
        encoded[label]=tuple(ROW_FMT.iter_unpack(raw))
        checks.append(receipt)
        goals.append((label,goal))
    differential=fork_differential(checks,encoded)
    ranks = []
    for permutation in ((0,1,3), (3,1,0), (0,1,2,3), (3,2,1,0)):
        ranks.append(join.sorted_goals(rt.n,[goals[k] for k in permutation]))
    orders=[[name for name,_ in r["final_label_score_order"]] for r in ranks]
    need(orders==[["B-late","A-middle","A-equal"],["B-late","A-equal","A-middle"],
                   ["A-late","B-late","A-middle","A-equal"],["A-late","B-late","A-equal","A-middle"]],
         "local stock list ordering or stable equal score changed")
    alt_receipts=[]
    alt_goals=[]
    for plan in (PLANS[2],PLANS[1]):
        label,v,_=plan
        costs,gate_sha=check_original(older,join,rt,page,ROUTES[v],3)
        goal,_raw,rec=run_case(prev,join,fr,idx,older,rt,page,ROUTES[v],costs,plan,3)
        need((rec["additive_numeric_candidate_comparison"],rec["native_raw_goal_score"])==(18,19),
             "different original route did not yield exact mode-3 tie")
        alt_goals.append((label,goal))
        alt_receipts.append({**rec,"native_candidate_gate_records_sha256":gate_sha})
    need(alt_receipts[0]["original_typed_path_sha256"]!=alt_receipts[1]["original_typed_path_sha256"],
         "mode-3 equal-score control must be over distinct physical paths")
    tie_tests=[join.sorted_goals(rt.n,alt_goals),join.sorted_goals(rt.n,tuple(reversed(alt_goals)))]
    need([x["final_label_score_order"] for x in tie_tests]==
         [[["A-late",19],["B-late",19]],[["B-late",19],["A-late",19]]],
         "distinct real path raw tie must retain caller test arrival order")
    return {"schema":SCHEMA,"release":NO_GO,"base_commit":BASE,
            "dependency":PARENT_HASH,"gates_promoted":[],"new_full_release_criteria":[],
            "native_SetDestination_or_RouteCalculation":False,"route_calculation_live":False,
            "route_finalization_complete":False,"maneuvers_executed":False,
            "original_BeNeLux_iso_sha256":rt.original_sha,"original_MP0_sha256":digest(rt.mp0),
            "mode_numeric":MODE,"parcel":PAGE,"parcel_sha256":digest(page.raw),
            "original_same_ordered_typed_vertices_at_endpoints":True,
            "actual_forward_arm_checks":{w:{"count":len(p[0]),"native_candidate_records_sha256":p[1]} for w,p in qualified.items()},
            "local_native_records":checks,"stock_local_goal_list_order_permutations":ranks,
            "fork_differential":differential,"mode3_distinct_paths_with_equal_raw_score":{
                "records":alt_receipts,"stable_arrival_orders":tie_tests},
            "linked_original_code":linkage,"frozen_native_sections":rt.n.stock_fingerprints,
            "comparison_prior":PR_COMPARATOR,"physical_acceptance":False,
            "scope":"One pinned original in two separate local modes; bounded stock slices. "
                    "Host supplies the candidates, memory and meeting scheduling. Local forward checks are not global route permissions. "
                    "First copy of raw score is not final cost; instructions stop before provider prerequisite. No final time, route, maneuver or driving."}


def main(argv=None):
    p=ArgumentParser(description=__doc__)
    for key in ("repo","modules","original"):
        p.add_argument("--"+key,type=Path,required=True)
    a=p.parse_args(argv)
    try:
        output=run(a.repo,a.modules,a.original)
    except (OSError,ValueError,KeyError,IndexError,struct.error,subprocess.SubprocessError) as e:
        p.exit(2,f"OMEGA 016 NAV HOLD: {e}\n")
    print(json.dumps(output,sort_keys=True,indent=2))


if __name__=="__main__":
    main()
