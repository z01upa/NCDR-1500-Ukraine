#!/usr/bin/env python3
"""Stock ordinary near-end meeting controls on exact BeNeLux.

Read-only, bounded component slices. Stops before the same unexecuted live
provider prerequisite. Host-owned numeric objects and independently stopped
slices are not OEM allocation, SetDestination or RouteCalculation.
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

from route_result_contract_018 import read_local_window

BASE = "712d4f60d86d3ce3b36453929fe5386ffc755605"
TREE = Path("research/omega-native-open-blocker-001")
OLD = TREE/"omega_absolute_017/navigation/native_route_endpoint_017.py"
OLD_SHA = "fb866f4769001a461b59bea2ee1b47d0efba9b7ea451058aee955cc2b98de8d2"
NO_GO = "BLOCKER 001 / NO_GO"
SCHEMA = "omega018-native-near-end-meeting-component-v1"


def need(ok, message):
    if not ok:
        raise ValueError(message)


def pinned(root):
    rev = subprocess.check_output(("git","--no-replace-objects","-C",str(root),"rev-parse","HEAD"),
                                  text=True,timeout=15).strip()
    need(rev==BASE,"wrong exact OMEGA 017 base")
    path = root/OLD
    raw = path.read_bytes()
    need(sha256(raw).hexdigest()==OLD_SHA,"old ordinary route helper differs")
    spec = spec_from_file_location("_o18_pinned_near_end",path)
    module = module_from_spec(spec)
    sys.modules[spec.name] = module
    exec(compile(raw,str(path),"exec"),vars(module))
    return module


def near_end(helpers, rt, page, path, mode, costs, which):
    old, prev, join, idx, fr, older = helpers
    n = rt.n
    heads, edges = old.ROUTES[path]
    # First-edge controls 017 are intentionally not repeated. A second-edge
    # meeting is the earliest nonempty trimmed forward wing. The last-edge
    # meeting gives the shortest ordinary nonempty reverse history.
    m = 1 if which=="second" else len(edges)-1
    db = fr.Frontier(n)
    index = idx.NativeIndex(n,db.nodes)
    front, f_trace = old.native_history(fr,idx,older,join,rt,page,mode,db,index,
        heads[:m+2],edges[:m+1],old.BEFORE,0,costs[:m+1])
    rear, r_trace = old.native_history(fr,idx,older,join,rt,page,mode,db,index,
        tuple(reversed(heads[m:])),tuple(reversed(edges[m:])),
        old.AFTER,1,tuple(reversed(costs[m:])))
    match_f, a = join.solution_match(n,idx,index,front)
    match_r, b = join.solution_match(n,idx,index,rear)
    need((match_f,match_r) == (rear,front), "different exact typed meeting on original histories")
    goal, jf = join.form_goal(n,db.nodes,front,rear)
    other, jr = join.form_goal(n,db.nodes,rear,front)
    f, r, score = struct.unpack_from("<III",goal)
    need(goal==other and r==rear and f==old.u32(db.nodes[front]) and f!=0 and
         old.u32(db.nodes[f])!=0 and score==sum(costs)+costs[m],
         "genuine goal must retain both wings and the original raw join score")
    expected_counts = (m+1,len(edges)-m)
    pre, copy_steps = old.goal_copy(n,goal)
    raw_windows = []
    receipts = []
    for side, member in enumerate((f,r)):
        check = join.wing_oracle(db.nodes,member,side)
        need(len(check)==expected_counts[side], "wrong shortest ordinary wing chain")
        spare = int(expected_counts[side] < 8)
        pre, raw, meta = old.retained_wing(prev,join,n,db.nodes,member,side,
                                           expected_counts[side]+spare,pre)
        need(meta["rows"]==expected_counts[side] and meta["stores"]==3*meta["rows"] and
             meta["unused_capacity"]==spare and meta["score_field_at_cut"]==score and
             meta["stopped_before_provider_prerequisite"] and
             meta["count_after"]==sum(expected_counts[:side+1]),
             "detached row receipts differ after the original provider cut")
        raw_windows.append(raw)
        receipts.append(meta)
    packed_rows = b"".join(raw_windows)
    observed = read_local_window(pre,packed_rows)
    rows = observed.rows
    need(tuple(x.local_typed_head_key for x in rows) == tuple((page.p<<12)|j for j in heads) and
         observed.count == len(edges)+1 and observed.raw_meeting_score==score,
         "wrong physically ordered S4 rows or finalization boundary")
    slots = []
    for i,row in enumerate(rows[1:],1):
        src = heads[i-1 if i<=m else i]
        eidx = edges[i-1]
        kind = older.road_class(page.edges[eidx][0])
        want = (kind<<24)|page.edges[eidx][4]
        slot = page.slot(src,eidx)
        need(row.local_wing_arm_slot==slot and row.raw_edge_word==want and
             row.road_class==kind and row.stored_edge_length_scalar==page.edges[eidx][4],
             "typed row metric or local arm slot differs")
        slots.append(slot)
    need(rows[0].raw_flags==0 and rows[0].raw_edge_word==rows[1].raw_edge_word,
         "wrong stored initial metric word")
    p = old.digest(old.canonical([(page.p,e,page.local[u],page.local[v])
                  for u,v,e in zip(heads[:-1],heads[1:],edges,strict=True)]))
    return dict(path=path,mode=mode,meeting=which,meeting_edge_index=m,
                physically_distinct_edges=len(edges),ordered_typed_path_sha256=p,
                original_history_sha256=[f_trace,r_trace],both_wings_retained=True,
                forward_after_trim_edge_count=m,reverse_edge_count=len(edges)-m,
                retained_row_sizes_per_wing=list(expected_counts),
                independent_unique_numeric_contribution=sum(costs),
                shared_edge_numeric_contribution=costs[m],
                observed_raw_goal_score=score,
                observed_raw_score_after_detached_rows=old.u32(pre,0x20),
                stored_s5_length_units=sum(page.edges[e][4] for e in edges),
                physically_ordered_row_words_sha256=old.digest(packed_rows),
                wing_relative_local_arm_slots=slots,
                stock_opposite_lookups=[a,b],native_goal_steps=[jf,jr],
                stock_copy_steps=copy_steps,stock_detached_wings=receipts)


def run(repo, modules, original):
    prior = pinned(repo)
    old = prior.pinned(repo/prior.OLD_DIR/prior.OLD,"_o18_near_end_nav016",prior.OLD_HASH)
    prev = old.load_parent(repo)
    join = prev.load_prior(repo)
    idx = join.load_013(repo)
    fr = idx.load_012(repo)
    older = fr.load_previous(repo)
    rt = older.Runtime(repo,modules,original)
    linkage = prior.static_links(rt.n)
    page = rt.page(old.PAGE)
    observed = []
    pairs = []
    for path,mode in prior.CASE:
        costs,_=old.check_original(older,join,rt,page,old.ROUTES[path],mode)
        second,last = (near_end((old,prev,join,idx,fr,older),rt,page,path,mode,costs,s)
                       for s in ("second","last"))
        need(second["retained_row_sizes_per_wing"][0]==2 and
             last["retained_row_sizes_per_wing"][1]==1 and
             second["ordered_typed_path_sha256"]==last["ordered_typed_path_sha256"] and
             second["stored_s5_length_units"]==last["stored_s5_length_units"],
             "smallest forward/reverse wing contrast did not retain same ordered path")
        pairs.append(dict(path=path,mode=mode,
                          fixed_path_sha256=second["ordered_typed_path_sha256"],
                          immediate_after_start_raw_score=second["observed_raw_goal_score"],
                          last_edge_raw_score=last["observed_raw_goal_score"],
                          physically_equal_not_assumed_byte_identical=True,
                          arm_slot_row_deltas=[
                              [i,a,b] for i,(a,b) in enumerate(zip(second["wing_relative_local_arm_slots"],
                                  last["wing_relative_local_arm_slots"],strict=True),1) if a!=b]))
        observed.extend((second,last))
    return dict(schema=SCHEMA,base_commit=BASE,release=NO_GO,gates_promoted=[],
                original_sha256=rt.original_sha,mp0_sha256=old.digest(rt.mp0),
                checked_parcel_sha256=old.digest(page.raw),
                stock_input_hashes=rt.n.stock_fingerprints,stock_linkage=linkage,
                controls=observed,pairs=pairs,
                first_edge_control_not_replayed=True,
                connected_oem_runtime=False,ordinary_provider_prefix_executed=True,
                provider_prerequisite_called=False,live_provider_return=False,allocator_called=False,
                final_native_cost=False,final_time=False,native_route_finalization=False,
                native_set_destination=False,native_route_calculation=False,physical_acceptance=False,
                scope="Stock opposite-history lookup, bounded ordinary goal and detached row writes only. "
                      "No fake provider return, permission claim, final route or driving.")


def main():
    p = ArgumentParser(description=__doc__)
    for name in ("repo","modules","original"):
        p.add_argument("--"+name,type=Path,required=True)
    a = p.parse_args()
    try:
        data = run(a.repo,a.modules,a.original)
    except (ValueError,OSError,KeyError,IndexError,struct.error,subprocess.SubprocessError) as exc:
        p.exit(2,"OMEGA 018 LOCAL NAV HOLD: "+str(exc)+"\n")
    print(json.dumps(data,sort_keys=True,indent=2,ensure_ascii=True))


if __name__=="__main__":
    main()
