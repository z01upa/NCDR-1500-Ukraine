"""Original map geometry -> native predecessor match -> local candidate fields.

Read-only component replay. No live provider, route-policy globals, open-list,
route, destination, or maneuver result. The caller passes original record
bytes between separate numeric ABI slices; no service is simulated.
"""
from __future__ import annotations

from argparse import ArgumentParser
from collections import Counter, defaultdict
from dataclasses import dataclass
from hashlib import sha256
from importlib.util import spec_from_file_location, module_from_spec
import json
from pathlib import Path
import struct
import subprocess
import sys

BASE = "8f8da17b0b6a5df0e9b2c189e4860fc991714601"
TREE = Path("research/omega-native-open-blocker-001")
TURN = "omega_absolute_010/navigation/turn_filter_010.py"
TURN_PIN = "f042061e17e1dd9f67e4c6eaf9c39e1fb604e292b2f65bb594cbaae818be5593"
PRIOR = "omega_absolute_010/navigation/NATIVE-NAVIGATION-010.json"
PRIOR_PIN = "5cfb7176d6d2b61aa97dfbd392eecb1df2a143ca061b00a84c383c9182169389"
SIZE, NODE_SIZE = 52, 76
META, NEIGH, OTHER = 0x18004000, 0x010F6D60, 0x010F74A0
SPEED_POINTER = 0x010DD8E0
GUARD = b"\xe6" * 16
COST_STOP = 0x010AC460

def need(ok, why):
    if not ok:
        raise ValueError(why)

def digest(data):
    return sha256(data).hexdigest()

def u16(b, i=0):
    return struct.unpack_from("<H", b, i)[0]

def u32(b, i=0):
    return struct.unpack_from("<I", b, i)[0]

def le32(value):
    return struct.pack("<I", value)

def key(parcel, i):
    return f"0x{parcel << 12 | i:08x}"

def typed(raw, pos=0):
    """Two original signed-coordinate words and lower 16 bits of a third."""
    return struct.unpack_from("<iiH", raw, pos)

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

def exact_file(path, pin):
    raw = path.read_bytes()
    need(digest(raw) == pin, "wrong pinned input: " + path.name)
    return raw

def load_turn(repo):
    path = repo / TREE / TURN
    src = exact_file(path, TURN_PIN)
    spec = spec_from_file_location("_omega011_pinned_turn_helper", path)
    mod = module_from_spec(spec)
    sys.modules[spec.name] = mod
    exec(compile(src, str(path), "exec"), vars(mod))
    return mod

def road_class(flags):
    return (flags >> 3) & 15

def anchor_divisor(flags, raw_speeds):
    """Not the rounded feet/s divisor used by the emitted 16-bit edge cost."""
    c = road_class(flags)
    return raw_speeds[3 if c == 7 and (flags & 7) else c]

def anchor_rank(previous, targets, raw_costs):
    """Independent scalar alternative, stable first-in-slot among equal quotients."""
    need(len(targets) == len(raw_costs), "mismatched anchor tables")
    choices = [j for j, target in enumerate(targets) if previous == target]
    read_scores = [(j, raw_costs[j][0] // raw_costs[j][1]) for j in choices]
    return min(choices, key=lambda j: (raw_costs[j][0] // raw_costs[j][1], j),
               default=None), read_scores

def predicted_cost(flags, length, speeds, biases):
    """Independent class-5/7 test-domain model of mode-2 arm and emitted cost."""
    c, group = road_class(flags), flags & 7
    need(0 < length < 65536 and c < 11 and (c != 5 or group < 5), "not a scoped cost")
    d, numerator = c, length
    if c == 5:
        d, numerator = 3, length * (15, 15, 15, 12, 11)[group] // 10
    elif c == 7 and group:
        d = 3
    before = ((numerator + biases[d]) // speeds[d]) & 0xffff or 1
    generic = ((length + biases[c]) // speeds[c]) & 0xffff or 1
    return before, before + (1000 if c == 10 else 0), generic

@dataclass
class Page:
    p: int
    raw: bytes
    heads: dict
    edges: tuple
    local: tuple
    external: tuple

    def ends_at(self, i, side):
        f, _, x, y, _ = self.edges[i]
        at = (x, y)[side]
        external = bool(f & (0x1000 << side))
        return at, external, (self.external if external else self.local)[at]

    def local_far(self, arm):
        edge, side = arm
        n, external, _ = self.ends_at(edge, 1-side)
        return None if external else n

    def slot(self, node, edge):
        found = [s for s, (e, _) in enumerate(self.heads[node]) if e == edge]
        need(len(found) == 1, "previous physical S5 not a unique arm of this S4")
        return found[0]

    def admit(self, node, modes, raw_speeds):
        return all(supported(self.edges[e], modes, raw_speeds) for e, _ in self.heads[node])

    def target_tuples(self, node):
        return [self.ends_at(i, 1-side)[2] for i, side in self.heads[node]]

def points(s0, raw, index, n):
    off, count = index[n]
    xy, _ = s0(raw[off:index[n+1][0]], count, bool(n))
    tagoff, tagcount = index[n+1]
    tags = list(struct.iter_unpack("<HB", raw[tagoff:index[n+2][0]]))
    need(len(tags) == tagcount and all(i < count for i, _ in tags), "S1/S3 extent")
    tags = dict(tags)
    return tuple((x, y, tags.get(i, 0)) for i, (x, y) in enumerate(xy))

def supported(row, modes, raw_speeds):
    f, _, _, _, w = row
    c = road_class(f)
    return (0 < w < 65536 and c < 11 and (c != 5 or (f & 7) < 5) and
            all(ds[c] > 0 for _, ds, _ in modes) and
            all(anchor_divisor(f, s) > 0 for s in raw_speeds))

class Runtime:
    def __init__(self, repo, modules, original):
        self.repo, self.modules = repo, modules
        self.turn = load_turn(repo)
        self.j, self.n, self.h, member, media = self.turn.turn_runtime(repo, modules)
        from s5_common import layout
        self.mp0 = member(original, "BNL", self.h)
        self.original_sha = media["BNL"][0]
        self.index = layout(self.mp0, self.h)
        self.speeds, self.ptr = [], []
        for mode in range(4):
            p = self.n.abi
            _, vm, _ = self.n.leaf(b"", p.SPEED_INIT, {"r4":mode}, 0, allowed=p.DIV_LEAVES, budget=15000)
            cell = vm.read(SPEED_POINTER, 4)
            address = u32(cell)
            need(address == p.BASESPEED+64*mode, "unchanged speed initializer pointer")
            self.speeds.append(struct.unpack("<16i", vm.read(address, 64)))
            self.ptr.append(cell)
        self.norms, self.outputs = {}, {}

    def page(self, p):
        a, rawsize, packedsize = self.index[p]
        raw = self.h[1](self.mp0[a:a+packedsize], rawsize)[1]
        s4, es = self.j.wire_rows(raw)
        index = [struct.unpack_from("<HH", raw, k*4) for k in range(11)]
        return Page(p, raw, dict(self.j.heads(s4, es)), es,
                    points(self.h[5], raw, index, 0), points(self.h[5], raw, index, 2))

    def fetch(self, pg, node, mode):
        if (pg.p,node,mode) in self.outputs:
            return self.outputs[pg.p,node,mode]
        need(pg.admit(node,self.n.tables,self.speeds), "unsupported untouched arm domain")
        if pg.p not in self.norms:
            self.norms[pg.p] = self.n.norm(pg.raw)
        norm = self.norms[pg.p]
        rows = pg.heads[node]
        raw, count, steps, _ = self.j.project(self.n,norm,pg.p,node,2,mode)
        need(count == len(rows), "stock mode2 count vs S4")
        primary, secondary = raw[:count*SIZE], raw[8*SIZE:(8+count)*SIZE]
        self.turn.ensure_projected(primary, pg.p, node, rows, pg.edges, norm)
        orientation, side_steps = self.turn.side_word(self.n,primary,pg.p,node,rows)
        for a, (s5, side) in enumerate(rows):
            e = primary[a*SIZE:(a+1)*SIZE]
            q = secondary[a*SIZE:(a+1)*SIZE]
            f, _, _, _, length = pg.edges[s5]
            far, external, triplet = pg.ends_at(s5,1-side)
            loc, foreign_self, own_tuple = pg.ends_at(s5,side)
            pred, _emit, _generic = predicted_cost(f,length,*self.n.tables[mode][1:])
            need(typed(e,28+12*side) == own_tuple == pg.local[node] and loc == node and not foreign_self,
                 "stock local side differs from physical S0/S1")
            need(typed(e,28+12*(1-side)) == typed(q,4) == triplet and
                 u32(q) == (0xfffffffe if external else pg.p<<12 | far),
                 "stock opposite tuple/key differs from physical S0/S1 or S2/S3")
            need(struct.unpack_from("<HH", e, 12) == (pred,pred), "mode2 16-bit cost vs independent math")
        z=(primary,secondary,orientation,steps,side_steps)
        self.outputs[pg.p,node,mode]=z
        return z

def caller_linkage(n):
    """Prove the exact stock call-site and local loop, no dynamic route policy claims."""
    import pypcode
    rom, base = n.nav, 0xfd1000
    ctx = pypcode.Context("SuperH4:LE:32:default")
    require_literal={0x010AC25C:OTHER, 0x010AC250:NEIGH, 0x010AC6B0:0x01016684,
                     0x010AC6B4:0x00FF8910, 0x010166F0:SPEED_POINTER}
    need(all(u32(rom,a-base)==v for a,v in require_literal.items()), "wrong native literal binding")
    need(u16(rom,0x010AC552-base)==1000, "wrong isolated class-10 surcharge word")
    for pc,mnem,body in (
        (0x010AC14C,"mov","r13,r7"), (0x010AC14E,"mov.l","0x10ac25c,r5"),
        (0x010AC152,"bsr","0x10ac610"), (0x010AC63A,"mov.l","@(0x1c,r8),r1"),
        (0x010AC64E,"mov.w","@(0xc,r13),r0"), (0x010AC656,"jsr","@r0"),
        (0x010AC65E,"jsr","@r0"), (0x010AC6A0,"cmp/gt","r4,r10"),
        (0x010AC6C8,"mov.w","r11,@(r0,r8)"), (0x010AC200,"tst","r13,r11"),
        (0x010AC202,"bf","0x10ac1de"), (0x010AC3B0,"mov.l","r1,@(0x4,r9)"),
        (0x010AC3CC,"mov.l","r3,@r9"), (0x010AC45E,"mov.l","r2,@(0x28,r9)"),
    ):
        a=ctx.disassemble(rom[pc-base:pc-base+2],base_address=pc,max_instructions=1).instructions[0]
        need(a.mnem.lower()==mnem and a.body.replace(" ","").lower()==body,
             "ordinary route code binding changed at " + hex(pc))

def find_anchor(rt, pg, node, mode, previous):
    """Call original incoming matcher on untouched 52-byte original arm records."""
    n=rt.n
    primary, secondary, orientation, _, _ = rt.fetch(pg,node,mode)
    rows=pg.heads[node]
    target=pg.target_tuples(node)
    costs=[(pg.edges[e][4],anchor_divisor(pg.edges[e][0],rt.speeds[mode])) for e,_ in rows]
    predicted, scores=anchor_rank(typed(previous),target,costs)
    expected=len(rows) if predicted is None else predicted
    P=n.abi
    def setup(v):
        v.put(META, bytes(0x4c))
        v.put(META+4, le32(pg.p<<12|node))
        v.put(META+0x18,previous)
        v.put(META+0x38,orientation+b"\xb7"*4)
        v.put(NEIGH,primary+GUARD)
        v.put(OTHER,secondary+GUARD)
        v.put(n.STACK+0x14,le32(len(rows)))
        v.put(SPEED_POINTER,rt.ptr[mode])
    _,v,events=n.leaf(b"", (0x010AC14C,0x010AC154),
        {"r10":META,"r13":NEIGH}, 0, stop=0x010AC6F4, setup=setup, budget=1800,
        allowed=((0x010AC610,0x010AC6F2),(0x01016684,0x010166AC),*P.DIV_LEAVES),
        watch=((META,META+0x4c,"numeric test record"),(NEIGH,NEIGH+len(primary)+16,"primary"),
               (OTHER,OTHER+len(secondary)+16,"opposite projection")))
    need(v.regs()["r11"]==expected, "stock predecessor matcher differs")
    checked=range(len(rows)) if predicted is None else [*range(scores[0][0]+1),*range(scores[0][0],len(rows))]
    for field,start1,start2,name in ((8,"0x010AC63C","0x010AC678","y"),
                    (4,"0x010AC644","0x010AC680","x"),(12,"0x010AC64E","0x010AC68A","u16")):
        xi,yi,tag=typed(previous)
        wants=[slot for slot in checked if (field==8 or target[slot][1]==yi)
               and (field!=12 or target[slot][0]==xi)]
        loads=[q["addr"] for q in events if q["kind"]=="READ" and q["pc"] in (start1,start2)]
        need(loads==[OTHER+SIZE*s+field for s in wants],"stock predecessor did not compare original "+name)
    need(v.read(NEIGH,len(primary)+16)==primary+GUARD and
         v.read(OTHER,len(secondary)+16)==secondary+GUARD,
         "caller maps are not read-only")
    state=v.read(META+0x38,6)
    if predicted is None:
        need(state==orientation+b"\xb7"*4, "no-match wrote original selection record")
    else:
        need(struct.unpack("<HHH",state)==(u16(orientation),predicted,rows[predicted][1])
             and ((u32(v.read(META+0x44,4))>>12)&7)==predicted,
             "native matched slot/side writer differs")
    # Each successful exact tuple causes one real original divide. The two
    # equivalent blocks evaluate the first matching candidate twice.
    wanted=[] if not scores else [scores[0][0]]+[s for s,_ in scores]
    length_reads=[(z["addr"],z["value"]) for z in events
                  if z["kind"]=="READ" and z["pc"] in ("0x010AC65E","0x010AC69A")
                  and "primary" in z["provenance"]]
    need(length_reads==[(NEIGH+SIZE*s+8,costs[s][0]) for s in wanted],
         "stock division arguments did not come from matching original legs")
    if scores:
        need(v.regs()["r10"] == min(value for _,value in scores) and all(
            z["registers_after"]["r5"] == costs[w][1] for z,w in zip(
                (z for z in events if z["kind"]=="READ" and z["pc"] in
                 ("0x010AC65E","0x010AC69A") and "primary" in z["provenance"]), wanted,strict=True)),
            "stock quotient or raw mode speed differs")
    return predicted,state,{"steps":v.steps,"typed_candidate_slots":[s for s,c in scores],
            "original_length_divisor_quotients":[[s,costs[s][0],costs[s][1],c] for s,c in scores],
            "reads_checked":len(events),"stock_selection_saved":predicted is not None,
            "stock_selection_slot":predicted,"parent_tuple_sha256":digest(previous)}

def run_gate(n, slot, exclusions):
    """Execute only the original successor iteration's mask-test branch."""
    blocked=bool((1<<slot)&exclusions)
    def setup(v):
        v.put(n.STACK+0x28,le32(slot))
    _,v,_=n.leaf(b"", (0x010AC1F8,0x010AC202),{"r11":exclusions},0,
                 stop=0x010AC1DE if blocked else 0x010AC204,setup=setup,budget=32)
    need(v.val(v.ctx.registers["r13"])==(1<<slot),
         "stock per-slot bit differs")
    return not blocked, v.steps

def emit_core(rt, pg, node, mode, state, slot, search_side=1):
    """Numeric partial candidate record, no full policy or graph expansion loop."""
    n=rt.n
    prim,other,sidebytes,_,_=rt.fetch(pg,node,mode)
    s5, side=pg.heads[node][slot]
    f,_,_,_,length=pg.edges[s5]
    need(road_class(f)!=9, "excluded class 9 outside this numeric success cut")
    at=NEIGH+SIZE*slot
    raw=prim[SIZE*slot:SIZE*(slot+1)]
    BUF=0x17000000
    def setup(v):
        v.put(META+0x38,state)
        v.put(NEIGH,prim+GUARD)
        v.put(BUF,bytes(NODE_SIZE)+GUARD)
        v.put(n.STACK+0x28,le32(slot))
    _,v,events=n.leaf(b"", (0x010AC362,0x010AC40A),
        {"r8":search_side,"r9":BUF,"r10":META,"r12":at,"r13":1<<slot},
        0,stop=COST_STOP,allowed=((0x010AC44C,0x010AC45E),),setup=setup,budget=130,
        watch=((at,at+SIZE,"projected leg"),(BUF,BUF+NODE_SIZE+16,"partial candidate")))
    out=v.read(BUF,NODE_SIZE)
    expected,after,generic=predicted_cost(f,length,*n.tables[mode][1:])
    far,external,typ=pg.ends_at(s5,1-side)
    far_key=0xfffffffe if external else pg.p<<12 | far
    packed_length=(road_class(f)<<24)|length
    need(u32(out)==pg.p<<12|s5 and u32(out,4)==far_key and
         out[12:24]==raw[28+12*(1-side):40+12*(1-side)] and typed(out,12)==typ and
         u32(out,0x30)==u32(raw,4) and u16(out,0x3a)==slot and u16(out,0x3c)==side and
         u32(out,0x48)==packed_length and u32(out,0x28)==after and
         (u32(out,0x44)&0x800)==(0x800 if side==search_side else 0) and
         v.read(BUF+NODE_SIZE,16)==GUARD and v.read(NEIGH,len(prim)+16)==prim+GUARD,
         "native partial candidate record differs from detached numeric oracle")
    reads=[(z["pc"],z["addr"],z["value"]) for z in events if z["kind"]=="READ"
           and z["pc"] in ("0x010AC382","0x010AC396")]
    expected_pc, cost_address=("0x010AC382",at+12) if side==search_side else ("0x010AC396",at+14)
    need(reads==[(expected_pc,cost_address,expected)], "wrong directional base cost read")
    cost_writes=[z["value"] for z in events if z["kind"]=="WRITE" and z["addr"]==BUF+0x28]
    need(cost_writes==([expected,after] if road_class(f)==10 else [expected]),
         "genuine +1000 branch provenance differs")
    return out,{"stock_steps":v.steps,"original_S5":key(pg.p,s5),"original_local_S4":key(pg.p,node),
        "far_S4":None if external else key(pg.p,far),"foreign_sentinel_fffffffe":external,
        "wire_length":length,"wire_class_index":road_class(f),"wire_category":f&7,
        "base_cost_u16":expected,"stock_partial_node_cost":after,"generic_S5_numeric_control":generic,
        "cost_source_arm_halfword_offset":cost_address-at,"search_side_abi_input":search_side,
        "candidate_record_sha256":digest(out),"far_tuple_sha256":digest(out[12:24]),
        "S10_shape_flag":bool(f&0x8000)}

def clean_args(pg, node, slot):
    i, side=pg.heads[node][slot]
    return i,side,pg.local_far((i,side))

def actual_predecessor(rt,pg,prev,node,edge,mode):
    source=rt.fetch(pg,prev,mode)[0]
    pos=pg.slot(prev,edge)
    s,which,far=clean_args(pg,prev,pos)
    a=source[pos*SIZE:(pos+1)*SIZE]
    need(s==edge and far==node and u32(a,20+4*(1-which))==(pg.p<<12|node),
         "detached source leg does not actually reach next S4")
    return a[28+12*which:40+12*which],digest(a)

def one_cut(rt,pg,node,mode,predecessor_tuple,slot, prior_edge=None):
    primary,other,orientation,mode2_steps,side_steps=rt.fetch(pg,node,mode)
    incoming,state,reanchor=find_anchor(rt,pg,node,mode,predecessor_tuple)
    need(incoming is not None,"stock predecessor should reidentify an original arm")
    if prior_edge is not None:
        need(pg.heads[node][incoming][0]==prior_edge,"ambiguous predecessor identity in stitched control")
    wire=rt.turn.source_arms(pg.heads[node],pg.edges)
    filtered=rt.turn.filter_call(rt.n,primary,state[:2],wire,incoming)
    exclusions=filtered["stock_exclusion_bits"]
    passes,mask_steps=run_gate(rt.n,slot,exclusions)
    negs=[]
    for g in range(len(wire)):
        if exclusions&(1<<g):
            go,steps=run_gate(rt.n,g,exclusions)
            need(not go,"native mask gate accepted a genuine locally excluded arm")
            negs.append([g,steps])
    record=None
    emitted=None
    if passes:
        record,emitted=emit_core(rt,pg,node,mode,state,slot)
    return record,{"parcel":pg.p,"S4_head":node,"mode":mode,"original_arm_count":len(wire),
       "native_mode2_steps":mode2_steps,"native_side_word_steps":side_steps,
       "native_incoming_match":reanchor,"mode2_neighbor_bytes_sha256":digest(primary),
       "mode2_opposite_bytes_sha256":digest(other),"native_local_exclusion_bits":exclusions,
       "native_gate_candidate_slot":slot,"native_gate_passed":passes,"native_mask_gate_steps":mask_steps,
       "genuine_excluded_arm_gate_checks":negs,"numeric_partial_candidate_only":emitted}

# Fixed original control identities selected by the independent S4/S5 scan.
# These are public edition graph keys, not coordinates or new navigation data.
CHAINS = {
    "opposite_orientation_two_successive_local_hops": (90, (46,5,0,6), (13,251,11)),
    "wide_S4_two_successive_local_hops": (93, (138,169,199,212), (112,331,330)),
    "class7_category_two_successive_local_hops": (90, (33,3,12,27), (147,153,152)),
}
ALIASES = ((133,71), (216,115))

def drive_chain(rt,pg,nodes,edges,mode):
    v,a,b,c=nodes
    e0,e1,e2=edges
    need(len(set(nodes))==4 and len(set(edges))==3, "not an independent multi-hop control")
    input_tuple,in_sha=actual_predecessor(rt,pg,v,a,e0,mode)
    slot1=pg.slot(a,e1)
    need(clean_args(pg,a,slot1)[2]==b, "first S4 mismatch")
    produced,first=one_cut(rt,pg,a,mode,input_tuple,slot1,e0)
    need(produced is not None and u32(produced,4)==(pg.p<<12|b), "first stock partial candidate misses the genuine next S4")
    # Forward the already projected genuine current endpoint, exactly as a
    # caller-owned tuple. The candidate's physical key and far tuple are
    # rechecked at the *next* original physical S4 before the next stock cut.
    primary_here=rt.fetch(pg,a,mode)[0]
    _,side1=pg.heads[a][slot1]
    at=SIZE*slot1+28+12*side1
    predecessor_at_b=primary_here[at:at+12]
    b_primary=rt.fetch(pg,b,mode)[0]
    b_slot_back=pg.slot(b,u32(produced)&0xfff)
    _,b_side=pg.heads[b][b_slot_back]
    j=b_slot_back*SIZE+28+12*b_side
    need(b_primary[j:j+12]==produced[12:24], "stock first candidate tuple changed at actual second S4")
    slot2=pg.slot(b,e2)
    need(clean_args(pg,b,slot2)[2]==c, "second physical S4 mismatch")
    next_record,second=one_cut(rt,pg,b,mode,predecessor_at_b,slot2,u32(produced)&0xfff)
    need(next_record is not None and u32(next_record,4)==(pg.p<<12|c),
         "second stock partial candidate misses genuine final S4")
    return {
        "input_original_incoming_leg_sha256":in_sha,
        "separate_stock_workspace_handoffs":True,
        "first_candidate_physical_key_and_far_tuple_bound_to_second":True,
        "native_partial_node_cost_sum_host_only":u32(produced,0x28)+u32(next_record,0x28),
        "locally_evaluated_components":[first,second],
    }

def destinations(rt,pg,node,mode,foreign):
    match=[]
    inc=pg.heads[node]
    for a, arm in enumerate(inc):
        prev=pg.local_far(arm)
        edge=arm[0]
        if prev is None or prev == node or not pg.admit(prev,rt.n.tables,rt.speeds):
            continue
        if pg.target_tuples(node).count(pg.local[prev]) != 1:
            continue
        mask,_=rt.turn.oracle(rt.turn.source_arms(inc,pg.edges),a)
        for b,(e,s) in enumerate(inc):
            her=pg.local_far((e,s))
            c=road_class(pg.edges[e][0])
            if e==edge or (mask>>b)&1 or (foreign and her is not None) or (not foreign and c!=10):
                continue
            ar, ar_sha=actual_predecessor(rt,pg,prev,node,edge,mode)
            result,stage=one_cut(rt,pg,node,mode,ar,b,edge)
            need(result is not None, "genuine controlled arm wrongly dropped")
            item={"source_leg_sha256":ar_sha,"component_stage":stage}
            if not foreign:
                raw_cost, gsteps=rt.j.original_generic(rt.n,rt.norms[pg.p],pg.p,e,mode)
                need(raw_cost == u32(result,0x28)-1000 and
                     raw_cost==stage["numeric_partial_candidate_only"]["generic_S5_numeric_control"],
                     "unchanged generic S5 and class-10 node comparison")
                item.update({"genuine_generic_S5_COST":raw_cost,"genuine_generic_stock_steps":gsteps})
            match.append(item)
            break
        if match:
            break
    need(len(match)==1, "lost original class10 or foreign head witness")
    return match[0]

def alias_controls(rt,pg,n):
    xy_groups=defaultdict(list)
    for k,t in enumerate(pg.target_tuples(n)):
        xy_groups[t[:2]].append(k)
    suspects=[g for g in xy_groups.values() if len(g)>1]
    need(len(suspects)==1 and len(suspects[0])==2, "expected original XY-only alias pair")
    a,b=suspects[0]
    tuples=pg.target_tuples(n)
    need(tuples[a][2]!=tuples[b][2], "original two-level tuple discriminator missing")
    confirmations=[]
    for mode in range(4):
        this=[]
        for k in (a,b):
            edge,_,prev=clean_args(pg,n,k)
            need(prev is not None, "selected alias no longer local")
            tup,h=actual_predecessor(rt,pg,prev,n,edge,mode)
            stock,_,obs=find_anchor(rt,pg,n,mode,tup)
            need(stock==k, "native conflated original coordinate aliases")
            this.append({"input_stock_leg_sha256":h,"S5":key(pg.p,edge),"match":obs,
                         "wrong_XY_first_would_select_different_arm":stock!=a})
        confirmations.append({"mode":mode,"controls":this})
    return {"parcel":pg.p,"head":n,"source_parcel_sha256":digest(pg.raw),
         "two_equal_XY_distinct_physical_original_tuples":True,"separate_original_control_arms":confirmations}

def miss_control(rt,pg,node,mode):
    primary,_,_,_,_=rt.fetch(pg,node,mode)
    _,side=pg.heads[node][0]
    local_tuple=primary[28+12*side:40+12*side]
    need(typed(local_tuple) not in pg.target_tuples(node),"no genuine wrong-way endpoint miss")
    got,_,details=find_anchor(rt,pg,node,mode,local_tuple)
    need(got is None and not details["stock_selection_saved"], "genuine wrong-side tuple accepted")
    return {"parcel":pg.p,"S4_head":node,"mode":mode,"origin":"same original arm but near endpoint rather than predecessor",
       "native_no_match_before_diagnostic":True,"matcher":details}

def address_seeded(rt,prior):
    """010 frozen original address output, not a fresh house search or start point."""
    address=prior["original_address_chain"]
    for case in address["original_positive_full_chains"]:
        packed=int(case["selected_key"],16)
        p,e=packed>>12,packed&0xfff
        pg=rt.page(p)
        f,_,u,v,length=pg.edges[e]
        need(case["native_edge_geometry_and_position"]["stored_length_word"]==length,
             "prior original address S5 length provenance differs")
        if f&0x3000 or u==v:
            continue
        prior_heads={obj["S4_head"]:obj for obj in case["local_endpoint_controls"]}
        for prev,now in ((u,v),(v,u)):
            if not all(pg.admit(a,rt.n.tables,rt.speeds) for a in (prev,now)):
                continue
            slots=pg.heads[now]
            a=pg.slot(now,e)
            if pg.target_tuples(now).count(pg.local[prev])!=1:
                continue
            route_mask,_=rt.turn.oracle(rt.turn.source_arms(slots,pg.edges),a)
            for j,(new_edge,new_side) in enumerate(slots):
                w=pg.local_far((new_edge,new_side))
                if j==a or bool((route_mask>>j)&1) or road_class(pg.edges[new_edge][0])==9 or w in (None,prev,now):
                    continue
                need(prior_heads[now]["parcel_sha256"]==digest(pg.raw) and
                     prior_heads[prev]["parcel_sha256"]==digest(pg.raw) and
                     prior_heads[now]["native_projected_arms_sha256"]==digest(rt.fetch(pg,now,0)[0]),
                     "byte handoff from frozen o010 address to actual o011 projection differs")
                tup,prior_leg=actual_predecessor(rt,pg,prev,now,e,0)
                r,report=one_cut(rt,pg,now,0,tup,j,e)
                need(r is not None,"stock candidate fields absent in original address-bound control")
                return {"immutable_010_receipt_sha256":PRIOR_PIN,"address_control":case["control"],
                      "prior_selected_exact_physical_S5":case["selected_key"],
                      "origin_previous_leg_sha256":prior_leg,
                      "actual_010_mode2_parcel_and_arm_wire_rechecked":True,
                      "house_search_not_rerun_and_address_point_not_a_route_start":True,
                      "component":report}
    raise ValueError("no fully mapped successor from exact original 010 address-selected edge")

def blocked_controls(rt, pg):
    """Authentic blocked arms selected by independent raw reasons, not patched rows."""
    wanted = ("matrix_bit_only","opposite_marker_missing_only","both_reasons")
    chosen = {}
    for node,arms in pg.heads.items():
        if node in (0,3,5,8) or len(arms)<2 or not pg.admit(node,rt.n.tables,rt.speeds):
            continue
        typed_ends=pg.target_tuples(node)
        wire=rt.turn.source_arms(arms,pg.edges)
        for j, arm in enumerate(arms):
            previous=pg.local_far(arm)
            if previous in (None,node) or typed_ends.count(pg.local[previous]) != 1 or not pg.admit(
                    previous,rt.n.tables,rt.speeds):
                continue
            _,reasons=rt.turn.oracle(wire,j)
            for slot,(matrix,marker) in enumerate(reasons):
                if slot==j or not (matrix or not marker):
                    continue
                tag=({(True,True):wanted[0],(False,False):wanted[1],(True,False):wanted[2]})[matrix,marker]
                if tag not in chosen:
                    chosen[tag]=(previous,node,arm[0],slot)
        if set(chosen)==set(wanted):
            break
    need(len(chosen)>=2,"too few independent original negative branches")
    output=[]
    for name,(prev,node,edge,slot) in sorted(chosen.items()):
        tup,_sha=actual_predecessor(rt,pg,prev,node,edge,0)
        r,detail=one_cut(rt,pg,node,0,tup,slot,edge)
        need(r is None and not detail["native_gate_passed"] and detail["numeric_partial_candidate_only"] is None,
             "original excluded arm yielded a partial node")
        output.append({"genuine_exclusion_reason":name,"stock_model":detail})
    return output

def source_shapes(rt, pg):
    return {e:shape for e,*_,shape,_ in rt.h[6](pg.raw,pg.p,rt.h[5])}

def reciprocal_scan(rt, anchor):
    """Original complementary foreign copies, no inferred live remapping."""
    seeds=(252,12)
    shape_ref=source_shapes(rt,anchor)
    src={e:(anchor.ends_at(e,0)[2],anchor.ends_at(e,1)[2],anchor.edges[e]) for e in seeds}
    candidates={e:[] for e in seeds}
    count=Counter()
    for p in range(len(rt.index)):
        pg=anchor if p == anchor.p else rt.page(p)
        count["original_parcels_scanned"]+=1
        for n,arms in pg.heads.items():
            if len(arms)<2:
                continue
            triples=defaultdict(int)
            xy=defaultdict(int)
            for i,s in arms:
                _,foreign,target=pg.ends_at(i,1-s)
                if not foreign:
                    triples[target]+=1
                    xy[target[:2]]+=1
            if not any(k>1 for k in xy.values()):
                continue
            if not pg.admit(n,rt.n.tables,rt.speeds):
                count["unsupported_collision_heads_not_counted"]+=1
                continue
            count["scoped_heads_with_repeated_XY"]+=1
            count["scoped_XY_collision_groups"]+=sum(x>1 for x in xy.values())
            count["scoped_typed_collision_groups"]+=sum(x>1 for x in triples.values())
        if p==anchor.p or all(a not in pg.local for a,b,row in src.values()):
            continue
        shapes=None
        for e2,(f2,d2,u2,v2,l2) in enumerate(pg.edges):
            if (f2&0x3000)!=0x2000:
                continue
            for e,(a,b,(f,d,u,v,length)) in src.items():
                if (f2&0xcfff)!=f&0xcfff or d2&0xffff!=d&0xffff or l2!=length:
                    continue
                if pg.ends_at(e2,0)[2]!=a or pg.ends_at(e2,1)[2]!=b:
                    continue
                shapes=shapes if shapes is not None else source_shapes(rt,pg)
                if shape_ref[e]==shapes[e2]:
                    candidates[e].append((pg,e2,shape_ref[e]))
    need(all(len(v)==1 for v in candidates.values()),
         "original counterpart is missing or ambiguous after full typed/shape/length/class comparison")
    return dict(sorted(count.items())), {e:v[0] for e,v in candidates.items()}

def across_parcels(rt,anchor,source_edge,peer):
    """The stock -2 result is a hard boundary; host binds one exact original pair."""
    target,target_edge,shape=peer
    left=anchor.ends_at(source_edge,1)
    right=target.ends_at(target_edge,0)
    need(not left[1] and not right[1] and left[0]==0 and anchor.p!=target.p,
         "peer physical records do not have complementary endpoint ownership")
    seed,_=actual_predecessor(rt,anchor,5,0,251,0)
    slot=anchor.slot(0,source_edge)
    record,first=one_cut(rt,anchor,0,0,seed,slot,251)
    need(record is not None and u32(record,4)==0xfffffffe and typed(record,12)==right[2],
         "actual native -2 sentinel not bound to the exact peer tuple")
    peer_rows=target.heads[right[0]]
    anchor_id=target.slot(right[0],target_edge)
    back_mask,_=rt.turn.oracle(rt.turn.source_arms(peer_rows,target.edges),anchor_id)
    eligible=[j for j,(e,s) in enumerate(peer_rows)
              if j!=anchor_id and not bool(back_mask&(1<<j)) and road_class(target.edges[e][0])!=9
              and target.local_far((e,s)) is not None]
    need(eligible,"no real peer candidate after independently matching the original pair")
    # An actual projected tuple from the previous original parcel, not a
    # replacement for the unavailable state around native -2 resolver.
    local_src=rt.fetch(anchor,0,0)[0]
    at=SIZE*slot+40
    arrived,second=one_cut(rt,target,right[0],0,local_src[at:at+12],eligible[0],target_edge)
    need(arrived is not None, "native scope did not create peer partial candidate")
    traced=[]
    for pg,e in ((anchor,source_edge),(target,target_edge)):
        raw,steps=rt.n.stock_vertices(rt.norms[pg.p],e,len(shape))
        need(tuple(typed(raw,z*12)[:2] for z in range(len(shape)))==shape,
             "real stock shaped/straight witness not equal on the reciprocal copy")
        traced.append({"geometry_sha256":digest(raw),"stock_vertex_steps":steps})
    return {"source_original_S5":key(anchor.p,source_edge),"peer_original_S5":key(target.p,target_edge),
            "complementary_S0_S2_domains":True,"candidate_unique_in_complete_exact_original":True,
            "length_flags_typed_ends_and_ordered_shape_independently_equal":True,
            "native_vertex_controls":traced,"vertex_count":len(shape),
            "offline_counterpart_handoff_only":True,"native_minus2_resolver_not_executed":True,
            "separate_local_native_components_before_and_after_offline_handoff":[first,second]}

def run(repo,modules,original):
    need(subprocess.check_output(["git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"],
                                text=True,timeout=30).strip()==BASE,"wrong exact OMEGA 010 revision")
    prior=json.loads(exact_file(repo/TREE/PRIOR,PRIOR_PIN))
    rt=Runtime(repo,modules,original)
    caller_linkage(rt.n)
    p90,p93=rt.page(90),rt.page(93)
    pages={90:p90,93:p93}
    chain=[]
    for name,(p,nodes,edges) in CHAINS.items():
        pg=pages[p]
        chain.append({"control":name,"p":p,"original_parcel_sha256":digest(pg.raw),
                    "four_mode_component_results":[drive_chain(rt,pg,nodes,edges,k) for k in range(4)]})
    aliases=[alias_controls(rt,rt.page(p),head) for p,head in ALIASES]
    no_match=[miss_control(rt,p90,0,m) for m in range(4)]
    special=[destinations(rt,p90,8,m,False) for m in range(4)]
    foreign=[destinations(rt,p90,0,m,True) for m in range(4)]
    addr=address_seeded(rt,prior)
    negatives=blocked_controls(rt,p90)
    census,twins=reciprocal_scan(rt,p90)
    crossing=[across_parcels(rt,p90,i,peer) for i,peer in sorted(twins.items())]
    total=sum(len(x["four_mode_component_results"])*2 for x in chain)+len(special)+len(foreign)+1+len(crossing)*2
    return {"schema":"omega011-stock-successor-local-v1","base_commit":BASE,
            "release":"BLOCKER 001 / NO_GO","original_BeNeLux_iso_sha256":rt.original_sha,
            "original_MP0_sha256":digest(rt.mp0),"native_inputs_sha256":rt.n.stock_fingerprints,
            "prior_exact_turn_helper_sha256":TURN_PIN,
            "system_services_or_route_policy_globals_executed":False,
            "route_calculation_or_physical_acceptance":False,"new_gates_promoted":[],
            "scope":"Read-only host ISO and memory staging; stock mode2, predecessor match, local exclusion, per-arm gate and numerical successor fields in distinct ABI cuts. No Dijkstra replacement or open-list.",
            "scoped_partial_native_candidate_records":total,
            "unchanged_windows":{"incoming_match":"0x010AC14C -> 0x010AC610 (stop before diagnostic branch)",
              "mask_gate":"0x010AC1F8..0x010AC202","numeric_output":"0x010AC362..0x010AC40A -> 0x010AC44C..0x010AC45E"},
            "two_successive_local_components":chain,"original_XY_alias_controls":aliases,
            "original_wrong_endpoint_no_match":no_match,"original_class10_cost_controls":special,
            "original_foreign_outputs_not_used_as_local_keys":foreign,
            "one_exact_address_boundary_stitch":addr,
            "independent_local_endpoint_tuple_census":census,
            "original_blocked_mask_gate_controls":negatives,
            "typed_original_cross_parcel_stitches":crossing,
            "not_claimed":["W32A","Data Manager","CoLocation","SetDestination","RouteCalculation",
            "native route choice","turn permission and general writer semantics","physical NCDR output"]}

def main():
    import pypcode
    parser=ArgumentParser(description=__doc__)
    for n in ("repo","modules","original"):
        parser.add_argument("--"+n,required=True,type=Path)
    a=parser.parse_args()
    try:
        need(sys.version_info[:2]==(3,12) and not sys.flags.optimize and pypcode.__version__=="3.3.3",
             "requires Python 3.12 without -O and PyPcode 3.3.3")
        print(json.dumps(run(a.repo.resolve(),a.modules.resolve(),a.original.resolve()),sort_keys=True,indent=2))
    except (ValueError,OSError,KeyError,IndexError,subprocess.SubprocessError) as e:
        parser.exit(2,"NAV011 not confirmed: "+str(e)+"\n")

if __name__=="__main__":
    main()
