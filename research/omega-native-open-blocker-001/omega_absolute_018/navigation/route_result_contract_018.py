#!/usr/bin/env python3
"""Decoding contract for known detached local row fields and prior exact receipts.

No inference of opaque fields, external branches, provider replies, allocation,
global termination, final cost/time, driving or physical navigation.
"""
from __future__ import annotations

from argparse import ArgumentParser
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import struct
import subprocess

TREE = Path("research/omega-native-open-blocker-001")
BASE = "712d4f60d86d3ce3b36453929fe5386ffc755605"
NO_GO = "BLOCKER 001 / NO_GO"
ROW = struct.Struct("<IH2sI")
SCHEMA = "omega018-pinned-component-result-contract-v1"
RECEIPTS = {
    (13,"NAV-INDEXED-FRONTIER"): "65f1fac2884f9efc9490d10c42ca997c93f9e8f50ae4f1d61780c57e8b7a2762",
    (14,"NAV-ROUTE-JOIN"): "cd07f69027c20d27ba97e4b67d494d04e25694469a40454813188b2b74babab0",
    (14,"NAV-REPARENT-ROWS"): "94d781c7be1863f8e8b4aff89098e8176764694d00191e572137c512e307883f",
    (15,"NAV-RETAINED-ROUTE"): "4ea3696735f5741cf902199e321bf0542e2f286d03fb03586aabfd2f137631e5",
    (15,"NAV-ENDPOINT-FRACTION"): "b619bfab4a807cd6d39aa4113f1c86f684cfad2ab36cb005651fa8d077189651",
    (16,"NAV-GOAL-ENCOUNTER"): "d4788ab836ab2ee2ba4de42404b1b1bee22e0925ff89eb9e98ea46723f04040c",
    (17,"NAV-ENDPOINT-FRONTIER"): "b6498a2d108f35f3a794c3f9f556b91fd2581649ba472b5e173907151bccc947",
    (17,"NAV-ENDPOINT-MIRROR"): "f437e6c2b48e26e358a59fdf039f5a1d35dac1a5e33a1a1e9d9ae20a5395482a",
}


def need(ok, message):
    if not ok:
        raise ValueError(message)


def u32(raw, offset):
    return struct.unpack_from("<I",raw,offset)[0]


@dataclass(frozen=True)
class DetachedRow:
    local_typed_head_key: int
    raw_flags: int
    untouched_two_bytes: bytes
    raw_edge_word: int

    @property
    def local_wing_arm_slot(self):
        return (self.raw_flags >> 4) & 7

    @property
    def road_class(self):
        return self.raw_edge_word >> 24

    @property
    def stored_edge_length_scalar(self):
        return self.raw_edge_word & 0xffffff


@dataclass(frozen=True)
class DetachedWindow:
    count: int
    raw_meeting_score: int
    rows: tuple[DetachedRow, ...]


def read_local_window(numeric_record,retained_rows):
    """Known pre-provider <IH2xI views only; opaque and untouched bytes remain raw."""
    need(type(numeric_record) is bytes and len(numeric_record)==0x28 and type(retained_rows) is bytes,
         "exact detached local object/owned row bytes required")
    count = u32(numeric_record,0x0c)
    need(0 <= count <= 64 and len(retained_rows) == 12*count, "row extent must equal observed count")
    rows = tuple(DetachedRow(*r) for r in ROW.iter_unpack(retained_rows))
    need(all(x.local_typed_head_key < 0xfffffffe for x in rows),
         "external sentinel requires a real provider; no local substitution")
    return DetachedWindow(count,u32(numeric_record,0x20),rows)


def endpoint_intervals(side,marker,lengths):
    """Exact integer preimages of detached position buckets 1..7.

    The two caller-supplied halfwords are not proved live provider return fields.
    Empty buckets for very short lengths are possible; they aren't omitted bits.
    """
    need(type(side) is int and side in (0,1) and type(marker) is int and marker in (1,2) and
         isinstance(lengths,(tuple,list)) and len(lengths)==2 and
         all(type(x) is int and 1<=x<=65535 for x in lengths), "bad positive detached numerics")
    lane = 2-marker
    length = lengths[lane]
    mirrored = side+lane!=1
    bias = length//2
    result = []
    for k in range(7):
        lo=max(0,(k*length-bias+5)//6)
        hi=min(length,((k+1)*length-bias-1)//6)
        if lo>hi:
            result.append(None)
        elif mirrored:
            result.append((length-hi,length-lo))
        else:
            result.append((lo,hi))
    return lane,length,mirrored,tuple(result)


def endpoint_bucket(side,marker,lengths,position):
    lane,L,mirrored,intervals=endpoint_intervals(side,marker,lengths)
    need(type(position) is int and 0<=position<=L,"position outside selected halfword")
    choices=[q for q,p in enumerate(intervals,1) if p is not None and p[0]<=position<=p[1]]
    need(len(choices)==1,"bucket preimage not uniquely partitioned")
    return lane,L,L-position if mirrored else position,choices[0]


def pinned(repo):
    rev=subprocess.check_output(("git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"),
                                text=True,timeout=15).strip()
    need(rev==BASE,"wrong historical OMEGA 017 base")
    found,sources={},{}
    for (n,name),wanted in RECEIPTS.items():
        disk=repo/TREE/f"omega_absolute_{n:03d}"/"navigation"/f"{name}-{n:03d}.json"
        raw=disk.read_bytes()
        need(sha256(raw).hexdigest()==wanted,"unexpected historical route receipt "+name)
        body=json.loads(raw)
        need(body["release"]==NO_GO and body.get("gates_promoted",[])==[] and
             body.get("new_full_release_criteria",[])==[],"higher acceptance not in this contract")
        found[name]=body
        sources[str(disk.relative_to(repo))]=wanted
    return found,sources


def run(repo):
    old,sources=pinned(repo)
    frontier=old["NAV-INDEXED-FRONTIER"]["original_components"][0]
    reparent=frontier["indexed_actual_native_reparent_control"]
    need(reparent["actual_original_costlier_then_cheaper"]==[67,49] and
         reparent["native_parent_pointer_changed"] is True,"score update not bound to original history")
    j=old["NAV-ROUTE-JOIN"]
    wings=j["original_two_wing_controls"]
    n_written=sum(r["row_count"] for q in wings for r in q["solution_wing_verified_row_writes"])
    need(n_written==18 and all(q["reverse_and_forward_perspectives_same_goal_bytes"] for q in wings),
         "historical two-wing row controls differ")
    prior_reparent=old["NAV-REPARENT-ROWS"]
    need(prior_reparent["native_reparent_changed_ordered_solution_rows"] and
         prior_reparent["worse_replay_was_held_and_solution_rows_identical"],
         "historical predecessor route output not bound")
    h=old["NAV-GOAL-ENCOUNTER"]
    a,b,c=(next(x for x in h["local_native_records"] if x["label"]==n)
           for n in ("A-middle","B-late","A-late"))
    raw=tuple(q["native_raw_goal_score"] for q in (a,b,c))
    add=tuple(q["additive_numeric_candidate_comparison"] for q in (a,b,c))
    need(raw==(72,65,64) and add==(62,63,62) and
         a["original_typed_path_sha256"]==c["original_typed_path_sha256"]!=b["original_typed_path_sha256"]
         and a["stored_S5_length_units"]==c["stored_S5_length_units"] and
         a["ordered_retained_raw_rows_sha256"]!=c["ordered_retained_raw_rows_sha256"],
         "exact score-versus-distance counterexample absent")
    associated=[]
    for q in (a,b,c):
        need(q["native_result_record_initial_score"] ==
             q["native_result_record_score_through_detached_row_frontier"] ==
             q["native_raw_goal_score"] and
             q["native_result_record_row_count"]==q["count_distinct_physical_S5"]+1,
             "old detached count and raw score no longer independent known scalars")
        associated.append(dict(label=q["label"],raw_meeting_score=q["native_raw_goal_score"],
             unique_additive_comparison=q["additive_numeric_candidate_comparison"],
             stored_metric_units=q["stored_S5_length_units"],retained_rows=q["native_result_record_row_count"]))
    endpoint=old["NAV-ENDPOINT-FRONTIER"]
    linkage=endpoint["stock_linkage"]
    starts=endpoint["single_wing_original_controls"]
    need(len(starts)==4 and all(x["row_writes_at_provider_cut"]==0 and
         x["goal_forward_null_after_native_trim"] and x["provider_stopped_before_current_thread_prerequisite"]
         for x in starts),"early provider boundary not bound")
    trims=old["NAV-RETAINED-ROUTE"]["original_local_post_row_controls"]
    need(all(w["stopped_before_provider_prerequisite"]
         for r in trims for w in r["exact_capacity"]+r["spare_capacity"]),
         "post-row provider boundary not bound")
    vectors=old["NAV-ENDPOINT-MIRROR"]["rows"]
    L=old["NAV-ENDPOINT-MIRROR"]["selected_original_length_scalar"]
    tie_count=0
    for r in vectors:
        side,marker,p=(r[k] for k in ("direct_side","numerical_marker","caller_position"))
        pair=(L,1) if marker==2 else (1,L)
        d=endpoint_bucket(side,marker,pair,p)
        m=endpoint_bucket(1-side,marker,pair,p)
        t=((12*p)%L==0 and ((12*p)//L)%2==1)
        need(d[3]==r["stock_direct_bucket"] and m[3]==r["stock_mirrored_bucket"] and
             t==r["exact_half_between_bins"] and d[3]+m[3]==8+int(t),
             "independent inverse half-step differs from original numeric vector")
        tie_count+=t
    need(len(vectors)==12 and tie_count==4 and endpoint["total_separate_numeric_cases"]==240 and
         old["NAV-ENDPOINT-FRACTION"]["cases"]==60,"recorded endpoint comparison scope is not exact")
    return dict(schema=SCHEMA,base_commit=BASE,release=NO_GO,receipt_sha256=sources,
        evidence="reconciled historical local stock observations, not rerun or newly accepted",
        fields=[
            dict(record="local goal",offset="+0x00/+0x04",kind="two wing references; first may be empty"),
            dict(record="local goal",offset="+0x08",kind="preliminary raw meeting score"),
            dict(record="held result",offset="+0x0c",kind="count of retained rows; not edge count"),
            dict(record="held result",offset="+0x20",kind="copied preliminary raw meeting score; not final"),
            dict(record="retained row",offset="+0x00",kind="32-bit local typed S4 head key"),
            dict(record="retained row",offset="+0x04",kind="16-bit flags; bits 4..6 local search wing's arm slot"),
            dict(record="retained row",offset="+0x06",kind="two bytes untouched by bounded writer"),
            dict(record="retained row",offset="+0x08",kind="32-bit original metric word; tested class high byte/length low bits"),
            dict(record="separate numeric descriptor",offset="+0/+4",kind="local input key and integer bucket 1..7"),
        ],
        verified_known_predecessor_balance=[67,49],
        historical_two_wing_row_writes=n_written,
        exact_same_path_ranking_counterexample=associated,
        raw_score_is_not_proof_of_final_time_cost_or_sorted_metric=True,
        byte_equality_invalid_as_only_physical_path_equality_test=True,
        stopped_before_provider={
            "same_unexecuted_prerequisite_call":linkage["provider_first_unexecuted_inner_call"],
            "unexecuted_target":linkage["provider_first_unexecuted_target"],
            "one_wing_before_rows":len(starts),
            "two_wing_after_rows":sum(len(x["exact_capacity"])+len(x["spare_capacity"]) for x in trims),
        },
        endpoint_arithmetic=dict(stock_cases_in_017=240,stock_cases_in_015=60,
            independent_018_interval_formula="choose j=2-marker; orient p if side+j=1 else L-p",
            bucket_preimage_formula="k=q-1; intersect 0..L with ceil((kL-floor(L/2))/6)..floor(((k+1)L-floor(L/2)-1)/6); mirror interval before selection",
            stock_reflection_pairs_checked_against_inverted_intervals=len(vectors),
            exact_half_tie_counterexamples=tie_count,
            model_only_buckets_by_small_scalar={str(L):[
               k for k,r in enumerate(endpoint_intervals(0,1,(1,L))[3],1) if r is not None
               ] for L in range(1,7)},
            formula_not_live_provider=True),
        unresolved=["live provider with genuine thread context", "external typed key resolution",
          "actual allocation and connected result publication", "global search stop criterion",
          "end-to-end SetDestination and RouteCalculation", "final metric/time/score semantics",
          "native maneuvers, rerouting and physical navigation"],
        gates_promoted=[],route_finalization_complete=False,media_created=False)


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True)
    args=p.parse_args()
    try:
        data=run(args.repo)
    except (ValueError,OSError,KeyError,IndexError,struct.error,subprocess.SubprocessError) as e:
        p.exit(2,"OMEGA 018 ROUTE CONTRACT HOLD: "+str(e)+"\n")
    print(json.dumps(data,sort_keys=True,indent=2,ensure_ascii=True))


if __name__=="__main__":
    main()
