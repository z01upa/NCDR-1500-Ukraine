#!/usr/bin/env python3
"""Read-only original early endpoint selection and ordinary detached position encoding.

No W32A, provider entry past its prerequisite, fake return value, native
allocator, SetDestination, RouteCalculation or navigation product. The late
arithmetic micro-slice uses explicit ordinary scalar inputs, separately.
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

BASE = "ee85fdb6b2f02438f717166de725df54c5fe9ee6"
OLD_ROOT = Path("research/omega-native-open-blocker-001")
OLD_DIR = OLD_ROOT / "omega_absolute_016/navigation"
OLD = "native_goal_order_016.py"
OLD_HASH = "2574a25a4c52b781b9dfb973d7c6a9ac53532a5e92e3c2c02223ecad2c338816"
NO_GO = "BLOCKER 001 / NO_GO"
SCHEMA = "omega017-native-early-and-oriented-endpoint-v1"
WING_FN = (0x010721B0, 0x01072426)
ENDPOINT_NUMERIC = (0x01072674, 0x010726CE)
PROVIDER_CUT = 0x00FFB7FC
DIV_STUB = (0x00FF8838, 0x00FF883E)
DIV_U32 = (0x01FBF6EC, 0x01FBF77E)
OUT, NODE = 0x17808600, 0x17808900
WORD = struct.Struct("<I")
GUARD = bytes.fromhex("02f3c15a") * 4
FILL = b"\xa5"
CASE = (("A",0),("B",0),("A",3),("B",3))


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(raw):
    return sha256(raw).hexdigest()


def stable(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":")).encode()


def u32(raw, offset=0):
    return WORD.unpack_from(raw,offset)[0]


def w32(v):
    return WORD.pack(v)


def scoped(repo):
    rev = subprocess.check_output(("git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"),
                                  text=True,timeout=30).strip()
    need(rev==BASE,"wrong exact OMEGA 016 commit")


def pinned(path, name, sha):
    raw = path.read_bytes()
    need(digest(raw)==sha,"wrong exact prior script")
    spec = spec_from_file_location(name,path)
    module = module_from_spec(spec)
    sys.modules[spec.name] = module
    exec(compile(raw,str(path),"exec"),vars(module))
    return module


def endpoint_model(side, marker, l0, l1, position):
    """Numerical reference; selected halfword need not be a physical S5 length."""
    need(all(type(x) is int for x in (side,marker,l0,l1,position)),
         "integer numerical records required")
    need(side in (0,1) and marker in (1,2) and 1 <= l0 <= 65535 and 1 <= l1 <= 65535,
         "unqualified ordinary side/marker/positive u16 pair")
    lane = 2-marker
    length = (l0,l1)[lane]
    need(0<=position<=length,"offset must be inside the selected segment")
    p = position if side+lane==1 else length-position
    q = 1+(6*p+length//2)//length
    need(1<=q<=7,"ordinary fraction outside 1..7")
    return lane,length,p,q


def thresholds(length):
    need(type(length) is int and 6 <= length <= 0xffff,"no six distinct qualified thresholds")
    t = tuple((k*length-length//2+5)//6 for k in range(1,7))
    need(len(set(t))==6 and all(0<v<=length for v in t),"invalid positive thresholds")
    return t


def samples(length, reflect):
    t = thresholds(length)
    direct = {0,length,length//2,*(p for q in t for p in (q-1,q))}
    return tuple(sorted(length-v if reflect else v for v in direct))


def static_links(n):
    from pypcode import Context
    ctx=Context("SuperH4:LE:32:default")
    checks={
        0x01072188:("mov.l","@(0x4,r8),r5"),
        0x0107218A:("mov","#0x1,r6"),
        0x0107218C:("mov","r10,r7"),
        0x0107218E:("bsr","0x10721b0"),
        0x010721E0:("cmp/eq","#0x1,r0"),
        0x010721E6:("bsr","0x1071fa8"),
        0x01072218:("bsr","0x10724b4"),
        0x010724E6:("shll8","r1"),
        0x0107258A:("jsr","@r0"),
        0x010725B2:("jsr","@r0"),
        0x01072674:("mov.l","@(0x18,r15),r1"),
        0x0107267A:("mov.l","r1,@r10"),
        0x0107267E:("mov.l","@(0xc,r8),r4"),
        0x01072684:("mov.w","@(r0,r3),r2"),
        0x0107269C:("mov","r4,r6"),
        0x010726A0:("sub","r4,r6"),
        0x010726CC:("mov.b","r0,@(0x4,r10)"),
    }
    for va,expected in checks.items():
        o=va-0x00FD1000
        ins=ctx.disassemble(n.nav[o:o+2],base_address=va,max_instructions=1).instructions[0]
        need((ins.mnem.lower(),ins.body.lower().replace(" ",""))==expected,
             f"wrong exact ordinary route binding at {va:#x}")
    for address,value in ((0x10726F4,0xffb7ec),(0x10726EC,0xffb92c),
                          (0x10726F0,DIV_STUB[0]),(0xff8840,0x010d7040),(0xffb964,0x0101213c)):
        need(u32(n.nav,address-0x00fd1000)==value,"wrong literal for stock dependency")
    need(u32(n.data,0x40)==DIV_U32[0],"wrong established ordinary division leaf")
    return {"one_wing_entry":"0x010721b0","opposite_search_call":"0x010721e6",
            "one_wing_early_endpoint_call":"0x01072218","endpoint_provider_call":"0x0107258a",
            "provider_first_unexecuted_inner_call":"0x00ffb7fc",
            "provider_first_unexecuted_target":"0x0101213c",
            "later_endpoint_record_provider_call_not_executed":"0x010725b2",
            "separate_position_numeric_slice":"0x01072674..0x010726cc"}


def single_wing(old,prev,j,idx,fr,older,rt,page,which,mode,costs):
    n=rt.n
    heads,edges=old.ROUTES[which]
    q=fr.Frontier(n)
    index=idx.NativeIndex(n,q.nodes)
    # Meeting on original first physical edge: exactly one real successor in
    # the forward history, not a removed or fabricated wing.
    forward,hf=old.native_history(fr,idx,older,j,rt,page,mode,q,index,heads[:2],edges[:1],
                                  old.BEFORE,0,costs[:1])
    reverse,hr=old.native_history(fr,idx,older,j,rt,page,mode,q,index,tuple(reversed(heads)),
                                  tuple(reversed(edges)),old.AFTER,1,tuple(reversed(costs)))
    a,ascope=j.solution_match(n,idx,index,forward)
    b,bscope=j.solution_match(n,idx,index,reverse)
    need((a,b)==(reverse,forward),"first-edge original native opposite lookup differs")
    goal,steps=j.form_goal(n,q.nodes,forward,a)
    symmetric,stepsr=j.form_goal(n,q.nodes,reverse,b)
    expect=u32(q.nodes[forward],0x0c)+u32(q.nodes[reverse],0x0c)
    need(expect==sum(costs)+costs[0] and goal==symmetric and
         (u32(goal),u32(goal,4),u32(goal,8))==(0,reverse,expect),
         "native join did not elide the forward predecessor at the original sentinel")
    result=copy_single(old,n,goal,reverse)
    empty_steps=empty_wing(old,n,result)
    nodes=dict(q.nodes)
    wantkey=u32(nodes[forward],0x14)
    wantmarker=2 if j.u16(nodes[forward],0x24)&0x800 else 1
    need(wantkey<0xfffffffe,"not an ordinary original local S4 provider key")
    header=index.header
    buf=index.table

    def setup(vm):
        for a,raw in nodes.items():
            vm.put(a,raw+GUARD)
        vm.put(prev.WINDOW_TABLE,header+GUARD)
        vm.put(idx.BUCKET,buf+GUARD)
        vm.put(old.RESULT,result+GUARD)

    _,vm,ev=n.leaf(b"", WING_FN, {"r4":old.RESULT,"r5":reverse,"r6":1,"r7":1},0,
        stop=PROVIDER_CUT,allowed=(j.REVERSE_MATCH,*idx.DIV,prev.ENDPOINT,prev.PROVIDER_PREFIX),
        setup=setup,budget=1600,watch=((old.RESULT,old.RESULT+old.RESULT_SIZE+16,"held numerical result"),
                  (prev.ROW-16,prev.ROW+128,"not allocated in this slice"),
                  (idx.BUCKET,idx.BUCKET+len(buf),"ordinary index bucket"),))
    want=bytearray(result)
    want[0x15]=wantmarker
    want[0x16]|=1
    final=vm.read(old.RESULT,old.RESULT_SIZE)
    need(final==bytes(want) and vm.read(old.RESULT+old.RESULT_SIZE,16)==GUARD and
         vm.read(prev.WINDOW_TABLE,len(header)+16)==header+GUARD and
         vm.read(idx.BUCKET,len(buf)+16)==buf+GUARD and
         all(vm.read(a,len(v)+16)==v+GUARD for a,v in nodes.items()),
         "stock one-wing branch did not preserve held rows and original history")
    regs=vm.regs()
    need((regs["r4"],regs["r8"],regs["r0"],vm.val(vm.ctx.registers["r13"]))==
         (wantkey,wantkey,0x0101213c,0),
         "unexpected one-wing provider prerequisite binding")
    need([(z["addr"],z["size"]) for z in ev if z["kind"]=="WRITE"]==
         [(old.RESULT+0x15,1),(old.RESULT+0x16,1)] and
         len([z for z in ev if z["kind"]=="READ" and z["provenance"]==["ordinary index bucket"]])==1,
         "normal early endpoint no longer stopped before row writes")
    return {"path":which,"mode":mode,"original_edges":len(edges),
            "original_physical_sequence_fingerprint":digest(stable(
              [(page.p,e,page.local[a],page.local[b]) for a,b,e in zip(heads[:-1],heads[1:],edges,strict=True)])),
            "native_goal_form_steps":[steps,stepsr],"native_opposite_lookups":[ascope,bscope],
            "original_history_hashes":[hf,hr],"native_joined_raw_score":expect,
            "raw_score_preserved_at_earlier_cut":u32(final,0x20)==expect,
            "goal_forward_null_after_native_trim":True,
            "empty_forward_native_call_returns_zero_without_rows":True,
            "empty_forward_native_call_steps":empty_steps,
            "actual_copier_single_wing_flag":1,
            "original_input_row_count_at_provider_cut":u32(final,12),
            "row_writes_at_provider_cut":0,
            "native_first_endpoint_marker":wantmarker,
            "provider_stopped_before_current_thread_prerequisite":True,
            "stock_steps_to_frontier":vm.steps}


def empty_wing(old,n,result):
    def setup(vm):
        vm.put(old.RESULT,result+GUARD)
    _,vm,ev=n.leaf(b"", WING_FN, {"r4":old.RESULT,"r5":0,"r6":0,"r7":1},0,
             setup=setup,budget=55,watch=((old.RESULT,old.RESULT+old.RESULT_SIZE+16,
                                          "unchanged held numerical result"),))
    need(vm.regs()["r0"]==0 and not ev and
         vm.read(old.RESULT,old.RESULT_SIZE+16)==result+GUARD,
         "ordinary absent wing does not exit without touching result")
    return vm.steps


def copy_single(old,n,goal,nonempty):
    initial=bytearray(FILL*old.RESULT_SIZE)
    initial[0x0c:0x10]=bytes(4)
    initial[0x24:0x28]=bytes(4)
    initial=bytes(initial)

    def setup(vm):
        vm.put(old.GOAL,goal+GUARD)
        vm.put(old.RESULT,initial+GUARD)

    _,vm,ev=n.leaf(b"", (old.COPY_START,old.COPY_ONLY_END),{"r8":old.GOAL,"r9":old.RESULT},
           0,stop=old.COPY_STOP,setup=setup,budget=32,
           watch=((old.RESULT,old.RESULT+old.RESULT_SIZE+16,"owned numerical result"),))
    raw=vm.read(old.RESULT,old.RESULT_SIZE)
    need(nonempty!=0 and u32(goal)==0 and u32(goal,4)==nonempty and
         vm.read(old.GOAL,28+16)==goal+GUARD and
         raw==initial[:0x20]+goal[8:12]+initial[0x24:] and
         vm.read(old.RESULT+old.RESULT_SIZE,16)==GUARD and
         tuple(vm.val(vm.ctx.registers["r%d"%q]) for q in (5,6,7))==(0,0,1) and
         [(z["addr"],z["size"]) for z in ev if z["kind"]=="WRITE"]==[(old.RESULT+0x20,4)],
         "ordinary first call is not empty-forward with single-wing flag")
    return raw


def position_run(n,key,side,marker,l0,l1,position):
    lane,length,p,q=endpoint_model(side,marker,l0,l1,position)
    need(type(key) is int and 0 <= key < 0xfffffffe,"no current original local key")
    frame=bytearray(FILL*0x2c)
    struct.pack_into("<I",frame,0x18,key)
    struct.pack_into("<HH",frame,0x24,l0,l1)
    note=FILL*12+w32(position)+FILL*8
    prefix=FILL*5+bytes([marker])+FILL*2
    want=w32(key)+bytes([q])+prefix[5:]

    def setup(vm):
        vm.put(n.STACK,frame+GUARD)
        vm.put(NODE,note+GUARD)
        vm.put(OUT-16,GUARD+prefix+GUARD)

    _,vm,ev=n.leaf(b"", ENDPOINT_NUMERIC, {
       "r8":NODE,"r9":lane,"r10":OUT,"r12":1-side,"r13":side},0,
       stop=ENDPOINT_NUMERIC[1],allowed=(DIV_STUB,DIV_U32),setup=setup,budget=280,
       watch=((OUT-16,OUT+8+16,"bounded endpoint descriptor"),
              (n.STACK+0x18,n.STACK+0x1c,"ordinary key word"),
              (n.STACK+0x24,n.STACK+0x28,"separate numeric denominator words"),
              (NODE+0xc,NODE+0x10,"ordinary position scalar")))
    need(vm.read(OUT-16,40)==GUARD+want+GUARD and
         vm.read(n.STACK,len(frame)+16)==frame+GUARD and
         vm.read(NODE,len(note)+16)==note+GUARD,
         "unchanged local descriptor arithmetic or source bounds differ")
    regs=vm.regs()
    need((regs["r5"],regs["r6"])==(length,p) and
         [(z["addr"],z["size"]) for z in ev if z["kind"]=="WRITE"]==[(OUT,4),(OUT+4,1)] and
         [(z["addr"],z["size"]) for z in ev if z["kind"]=="READ" and
           "separate numeric denominator words" in z["provenance"]]==[(n.STACK+0x24+2*lane,2)],
         "wrong actual selected halfword, position or result field")
    return (position,p,q,vm.steps)


def positions(old,rt,page):
    by_role=[]
    n=rt.n
    for path in ("A","B"):
        heads,edges=old.ROUTES[path]
        for role,i in (("origin",0),("destination",-1)):
            e=edges[i]
            v=heads[i]
            l0,l1=page.edges[e][4],page.edges[edges[3]][4]
            need(l0!=l1 and min(l0,l1)>=6,"contrast requires different original positive lengths")
            checks=[]
            for side in (0,1):
                for marker in (1,2):
                    lane=2-marker
                    length=(l0,l1)[lane]
                    reflected=side+lane!=1
                    data=[position_run(n,page.p<<12|v,side,marker,l0,l1,p)
                          for p in samples(length,reflected)]
                    need({r[2] for r in data}==set(range(1,8)),"missing observed position bucket")
                    direct_model_misses=sum(r[2]!=1+(6*r[0]+length//2)//length for r in data)
                    need(bool(direct_model_misses)==reflected,"no actual contrast with unreflected model")
                    checks.append({"endpoint_side":side,"supplied_marker":marker,"selected_word_index":lane,
                                   "selected_denominator":length,"reflects_position":reflected,
                                   "actual_quantized_output_sha256":digest(stable(data)),
                                   "cases":len(data),"direct_model_misses":direct_model_misses,
                                   "all_seven_values_observed":True})
            by_role.append({"path":path,"endpoint_role":role,
                            "numerical_lengths_from_original_S5":[l0,l1],
                            "qualification":"explicit original scalars after isolated ABI boundary; "
                                            "not a live provider response or an observed address",
                            "cases_by_side_and_marker":checks})
    return by_role


def run(repo,modules,original):
    scoped(repo)
    old=pinned(repo/OLD_DIR/OLD,"_omega017_previous_navigation",OLD_HASH)
    prev=old.load_parent(repo)
    j=prev.load_prior(repo); idx=j.load_013(repo); fr=idx.load_012(repo)
    older=fr.load_previous(repo)
    rt=older.Runtime(repo,modules,original)
    linkage=static_links(rt.n)
    page=rt.page(old.PAGE)
    results=[]
    for label,mode in CASE:
        costs,_=old.check_original(older,j,rt,page,old.ROUTES[label],mode)
        results.append(single_wing(old,prev,j,idx,fr,older,rt,page,label,mode,costs))
    ep=positions(old,rt,page)
    return {"schema":SCHEMA,"base_commit":BASE,"release":NO_GO,"gates_promoted":[],
            "route_calculation_live":False,"native_SetDestination_or_RouteCalculation":False,
            "route_finalization_complete":False,"physical_acceptance":False,
            "later_numeric_slice_contiguous_with_early_native_provider":False,
            "new_full_release_criteria":[],"stock_linkage":linkage,"stock_input_hashes":rt.n.stock_fingerprints,
            "original_BeNeLux_iso_sha256":rt.original_sha,"original_MP0_sha256":digest(rt.mp0),
            "original_parcel_sha256":digest(page.raw),"single_wing_original_controls":results,
            "separate_oriented_numeric_descriptor_controls":ep,
            "total_separate_numeric_cases":sum(x["cases"] for y in ep for x in y["cases_by_side_and_marker"]),
            "prior_code_sha256":OLD_HASH,
            "scope":"Normal one-wing original frontier and separate position arithmetic only; no provider return,"
                    " no live allocator, native route finalization, complete cost/distance/time, or driving."}


def main():
    p=ArgumentParser(description=__doc__)
    for name in ("repo","modules","original"):
        p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    try:
        result=run(a.repo,a.modules,a.original)
    except (ValueError,OSError,KeyError,IndexError,struct.error,subprocess.SubprocessError) as e:
        p.exit(2,"OMEGA 017 NAV HOLD: "+str(e)+"\n")
    print(json.dumps(result,sort_keys=True,indent=2))


if __name__=="__main__":
    main()
