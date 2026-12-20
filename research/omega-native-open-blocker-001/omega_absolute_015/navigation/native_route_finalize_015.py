#!/usr/bin/env python3
"""Pinned original two-wing rows -> stock retained windows -> endpoint provider cut.

Only valid caller-owned, bounded numeric records; no guest service or allocator
is provided. Original bytes are input, never output. Scope is a local route
result component, not search termination, full cost, or full RouteCalculation.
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

BASE = "7ca5eeff19c899cbe3550819282d80dbee7473d6"
TREE = Path("research/omega-native-open-blocker-001")
PRIOR = TREE / "omega_absolute_014/navigation/native_route_join_014.py"
PRIOR_SHA = "01eabf2350d1b754a95fd5314267d3f5ff3aa3df899b593ce3bbca5fc2030d4c"
SCHEMA = "omega015-native-retained-route-window-v1"
NO_GO = "BLOCKER 001 / NO_GO"
ROW = 0x17808000
ROUTE = 0x17808400
WINDOW = 0x17808600
WINDOW_TABLE = 0x010F77C0
PATTERN = b"\xa5"
GUARD = b"\x5a\x96\xe1\xc3" * 4
ROW_SIZE, NODE_SIZE = 12, 0x44
ROWS = (0x01072246, 0x01072408)
STOP = 0x00FFB7FC
ENDPOINT = (0x010724B4, 0x0107258C)
PROVIDER_PREFIX = (0x00FFB7EC, 0x00FFB7FC)
TRIM = (0x01072428, 0x010724B2)
OUT_MEM_LEN, TABLE_MEM_LEN, WINDOW_MEM_LEN = 0x28, 0x64, 0x0C
READONLY_NODE = "bounded original numerical nodes"


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(data):
    return sha256(data).hexdigest()


def u32(data, offset=0):
    return struct.unpack_from("<I", data, offset)[0]


def w32(x):
    return struct.pack("<I", x)


def pairs_guarded(buffer_pointer, capacity, rows, side):
    """Independent oracle for the written window, discarded range, and count."""
    need(type(rows) is type(capacity) is type(side) is int and
         0 < rows <= capacity <= 8 and side in (0,1), "not a valid complete bounded chunk")
    spare = capacity - rows
    if side == 0:
        return buffer_pointer + spare * ROW_SIZE, buffer_pointer if spare else 0, spare
    return buffer_pointer, buffer_pointer + rows * ROW_SIZE if spare else 0, spare


def load_prior(repo):
    path = repo / PRIOR
    source = path.read_bytes()
    need(digest(source) == PRIOR_SHA, "wrong immutable OMEGA 014 source")
    spec = spec_from_file_location("_omega015_pinned_prior", path)
    mod = module_from_spec(spec)
    sys.modules[spec.name] = mod
    exec(compile(source, str(path), "exec"), vars(mod))
    return mod


def anchors(n):
    """Normal stock caller linkage, not an inferred upper-level policy."""
    import pypcode
    ctx = pypcode.Context("SuperH4:LE:32:default")
    expects = {
        0x010723A2:("mov.l","r5,@r10"),
        0x010723EE:("bsr","0x1072428"),
        0x010723F0:("mov.l","@(0x24,r15),r4"),
        0x010723F6:("add","r0,r3"),
        0x010723FC:("mov.l","r3,@(0xc,r12)"),
        0x01072406:("bsr","0x10724b4"),
        0x0107247E:("mov.l","r1,@(0x4,r8)"),
        0x010724A4:("mov.l","r3,@(0x34,r4)"),
        0x0107258A:("jsr","@r0"),
        0x00FFB7FA:("mov.l","0xffb964,r0"),
        0x00FFB7FC:("jsr","@r0"),
    }
    for at,(m,b) in expects.items():
        word=n.nav[at-0xfd1000:at-0xfd1000+2]
        ins=ctx.disassemble(word,base_address=at,max_instructions=1).instructions[0]
        need((ins.mnem.lower(),ins.body.replace(" ","").lower())==(m,b),
             "wrong unchanged stock linkage")
    need(u32(n.nav,0x0107256C-0xfd1000)==WINDOW_TABLE, "wrong discarded span global")
    need(u32(n.nav,0x010726F4-0xfd1000)==PROVIDER_PREFIX[0] and
         u32(n.nav,0x00FFB964-0xfd1000)==0x0101213C,
         "wrong ordinary provider entry / unexecuted prerequisite linkage")
    return {"row_loop_start":f"0x{ROWS[0]:08x}","trim_leaf_entry":f"0x{TRIM[0]:08x}",
            "endpoint_entry":f"0x{ENDPOINT[0]:08x}",
            "ordinary_provider_entry":f"0x{PROVIDER_PREFIX[0]:08x}",
            "provider_prerequisite_call_stop_before":f"0x{STOP:08x}",
            "provider_prerequisite_unexecuted_target":"0x0101213c"}


def wing_capture(j, frontier, index, prior, rt, fixture, mode):
    captured=[]
    old_walk=j.walk_wing
    def tap(n,nodes,head,side):
        result=old_walk(n,nodes,head,side)
        captured.append((dict(nodes),head,side,result))
        return result
    # Instrument only private Python harness input/output; no guest modification.
    j.walk_wing=tap
    try:
        report,goal=j.controls(frontier,index,prior,rt,fixture,mode)
    finally:
        j.walk_wing=old_walk
    need([x[2] for x in captured]==[0,1], "expected two original detached stock wings")
    return report,goal,captured


def finish_wing(j, n, owned, capacity, accumulated):
    nodes,head,side,(prior_rows,prior_log)=owned
    oracle=j.wing_oracle(nodes,head,side)
    n_rows=len(oracle)
    kept,drop,spare=pairs_guarded(ROW,capacity,n_rows,side)
    need(prior_rows==oracle and all(0<=k<0xfffffffe for k,_,_ in oracle),
         "prior detached readback or local identity mismatch")
    amount=capacity*ROW_SIZE
    offset=kept-ROW
    prior_binary=b"".join(struct.pack("<IH",k,f)+PATTERN*2+w32(x) for k,f,x in oracle)
    need(digest(prior_binary)==prior_log["rows_sha256"],"independent row encoding disagrees")
    route=bytearray(PATTERN*OUT_MEM_LEN)
    route[12:16]=w32(accumulated)
    route[0x16]=route[0x1e]=0xa4
    route[0x24:0x28]=w32(0)  # ordinary local route, caller-selected numeric flag
    route=bytes(route)
    chunk=w32(0)+w32(ROW)+w32(capacity)
    table=PATTERN*TABLE_MEM_LEN
    expected_rows=PATTERN*offset+prior_binary+PATTERN*(amount-offset-len(prior_binary))

    def setup(v):
        for a,record in nodes.items():
            v.put(a,record+GUARD)
        v.put(ROW-16,GUARD+PATTERN*amount+GUARD)
        v.put(ROUTE,route+GUARD)
        v.put(WINDOW,chunk+GUARD)
        v.put(WINDOW_TABLE,table+GUARD)
        # These words are the documented valid entry state of a pre-supplied
        # numeric chunk, not outputs of an allocator or a claimed OS service.
        v.put(n.STACK+0x18,w32(1 if side else 0xffffffff))
        v.put(n.STACK+0x24,w32(WINDOW))

    watched=((ROW-16,ROW+amount+16,"bounded row chunk"),
             (ROUTE,ROUTE+len(route)+16,"bounded output accumulator"),
             (WINDOW,WINDOW+len(chunk)+16,"bounded chunk descriptor"),
             (WINDOW_TABLE,WINDOW_TABLE+len(table)+16,"discarded span fields"),
             *((a,a+NODE_SIZE+16,READONLY_NODE) for a in nodes))
    _,vm,ev=n.leaf(b"", ROWS, {"r8":head,"r9":side,
                               "r10":ROW if side else ROW+amount-ROW_SIZE,
                               "r11":capacity,"r12":ROUTE,"r13":1-side},
                   0, stop=STOP,allowed=(TRIM,ENDPOINT,PROVIDER_PREFIX),setup=setup,budget=800,watch=watched)
    need(vm.read(ROW-16,amount+32)==GUARD+expected_rows+GUARD,
         "native contiguous store sequence or retained window differs")
    need(vm.read(WINDOW,len(chunk)+16)==chunk[:4]+w32(kept)+w32(n_rows)+GUARD,
         "native retained span or count differs")
    need(vm.read(WINDOW_TABLE,len(table)+16)==table[:0x34]+w32(drop)+w32(spare)+table[0x3c:]+GUARD,
         "native discarded window/pointer differs")
    endpoint=j.parent_chain(nodes,head)[-2]
    endpoint_node=nodes[endpoint]
    provider_key=u32(nodes[u32(endpoint_node)] if side else endpoint_node,0x14)
    need(provider_key<0xfffffffe,"not a proven local endpoint provider key")
    wanted_route=bytearray(route)
    wanted_route[12:16]=w32(accumulated+n_rows)
    endpoint_field=0x18 if side else 0x10
    wanted_route[endpoint_field+5]=2 if j.u16(endpoint_node,0x24)&0x800 else 1
    wanted_route[endpoint_field+6]|=1
    need(vm.read(ROUTE,len(route)+16)==bytes(wanted_route)+GUARD,
         "native cumulative retained count or endpoint marker differs")
    need(all(vm.read(a,NODE_SIZE+16)==rec+GUARD for a,rec in nodes.items()),
         "post-write processor unexpectedly mutates original numerical source")
    regs=vm.regs()
    need((regs["r4"],regs["r8"],vm.val(vm.ctx.registers["r13"]),regs["r0"])==
         (provider_key,provider_key,side,0x0101213C),
         "endpoint's next stock provider call has different original local key or dependency")
    row_events=[(e["addr"],e["size"]) for e in ev if e["kind"]=="WRITE" and "bounded row chunk" in e["provenance"]]
    idx0=offset//ROW_SIZE
    order=range(idx0,idx0+n_rows) if side else range(idx0+n_rows-1,idx0-1,-1)
    need(row_events==[(ROW+i*ROW_SIZE+f,nb) for i in order for f,nb in ((0,4),(4,2),(8,4))],
         "unexpected writes outside exact retained route row fields")
    r=vm.read(kept,n_rows*ROW_SIZE)
    return r, {"side":side,"provided_capacity_rows":capacity,"count_before":accumulated,
               "retained_rows":n_rows,"reported_unused_rows":spare,
               "retained_byte_offset":offset,"writes":len(row_events),
               "count_after":u32(vm.read(ROUTE,OUT_MEM_LEN),12),"retained_rows_sha256":digest(r),
               "native_instructions":vm.steps,"ordinary_local_endpoint_marker":wanted_route[endpoint_field+5],
               "same_actual_provider_key_from_original_history":True,
               "stopped_before_provider_prerequisite":True}


def run(repo, modules, original):
    head=subprocess.check_output(["git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"],
                                 text=True,timeout=30).strip()
    need(head==BASE,"wrong exact OMEGA 014 base commit")
    j=load_prior(repo)
    index=j.load_013(repo)
    frontier=index.load_012(repo)
    prior=frontier.load_previous(repo)
    rt=prior.Runtime(repo,modules,original)
    anchor=anchors(rt.n)
    controls=[]
    for fixture in j.FIXTURES:
        for mode in fixture[-1]:
            observed,goal,owned=wing_capture(j,frontier,index,prior,rt,fixture,mode)
            once=[]
            for spare in (0,2):
                out=[]
                total=0
                for o in owned:
                    raw,cut=finish_wing(j,rt.n,o,len(o[3][0])+spare,total)
                    total=cut["count_after"]
                    out.append((raw,cut))
                joined=b"".join(p[0] for p in out)
                need([row[0] for row in struct.iter_unpack("<IH2xI",joined)]==
                     [fixture[0]<<12|h for h in fixture[1]],"native finalized row window not ordered")
                need(total==len(fixture[1]), "stock final count differs from exact edge path vertices")
                once.append((joined,[x[1] for x in out]))
            need(once[0][0]==once[1][0],"same original route rows depend on spare buffer capacity")
            length=sum(rt.page(fixture[0]).edges[e][4] for e in fixture[2])
            controls.append({
                "parcel":fixture[0],"mode":mode,
                "original_parcel_sha256":observed["original_parcel_sha256"],
                "shared_join_raw_score":u32(goal,8),
                "independent_unique_edge_candidate_score":observed["independent_joined_simple_chain_local_score"],
                "original_S5_length_units_sum":length,
                "full_cost_time_or_length_consumed_by_post_rows":False,
                "actual_retained_route_rows_sha256":digest(once[0][0]),
                "exact_capacity":once[0][1],"spare_capacity":once[1][1]})
    return {"schema":SCHEMA,"base_commit":BASE,"release":NO_GO,"gates_promoted":[],
            "new_full_release_criteria":[],"route_calculation_live":False,
            "native_SetDestination_or_RouteCalculation":False,
            "route_finalization_complete":False,
            "original":{"iso_sha256":rt.original_sha,"mp0_sha256":digest(rt.mp0)},
            "original_BeNeLux_iso_sha256":rt.original_sha,"original_MP0_sha256":digest(rt.mp0),
            "dependency":PRIOR_SHA,"frozen_native_sections":rt.n.stock_fingerprints,
            "stock_bindings":anchor,"original_local_post_row_controls":controls,
            "scope":"Actual unchanged row stores, front/back chunk trim and row aggregation on original typed legs. "
                    "Reached but did not call the native provider prerequisite. No actual allocation, live provider, final cost/time, maneuvers, search termination or driving."}


def main(argv=None):
    p=ArgumentParser(description=__doc__)
    for key in ("repo","modules","original"):
        p.add_argument("--"+key,type=Path,required=True)
    a=p.parse_args(argv)
    try:
        print(json.dumps(run(a.repo,a.modules,a.original),sort_keys=True,indent=2))
    except (OSError,ValueError,KeyError,IndexError,struct.error,subprocess.SubprocessError) as e:
        p.exit(2,f"OMEGA 015 NAV HOLD: {e}\n")


if __name__=="__main__":
    main()

