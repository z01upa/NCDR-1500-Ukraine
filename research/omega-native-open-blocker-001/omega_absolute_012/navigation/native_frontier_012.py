"""Exact original MP0 -> stock candidate and heap fragments -> bounded host control.

This is not Siemens RouteCalculation. The explored state graph and zero
heuristic belong to a laboratory comparator. No provider, system context,
OEM dispatch, route policy flags, allocator response or device transport is
simulated. The stock heap mutation regions stop before diagnostic/grow calls.
"""
from __future__ import annotations

from argparse import ArgumentParser
from collections import Counter, defaultdict, deque
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import struct
import subprocess
import sys

BASE = "f3811485a3f76977114d70ed045037f89980812b"
TREE = Path("research/omega-native-open-blocker-001")
DEP = TREE / "omega_absolute_011/navigation/native_successor_011.py"
DEP_SHA = "fe00cc4f6e24145e2cd8e06b4e52d6e214d1ced7a72f130e253aa7da249f1cdb"
SCOPE = ((93,169,112,140,138,329,(0,3)), (90,33,147,12,3,153,(1,)))
CAP = 48
SIZE = 52
NEIGH, META, OTHER = 0x010F6D60, 0x18004000, 0x010F74A0
RECORD, CONTEXT = 0x17710000, 0x17740000
Q, SLOTS, SCRATCH = 0x17800400, 0x17800800, 0x17A00000
NODE_BYTES = 0x44
G, PRIOR = 0x0c, 0x10
POISON = b"\xd2\x41\xb8\x7e"*4
U32 = 0xffffffff

def need(ok, msg):
    if not ok:
        raise ValueError(msg)

def digest(data):
    return sha256(data).hexdigest()

def blob(value):
    return json.dumps(value,sort_keys=True,separators=(",", ":")).encode()

def u32(b, off=0):
    return struct.unpack_from("<I",b,off)[0]

def u16(b, off=0):
    return struct.unpack_from("<H",b,off)[0]

def w32(x):
    return struct.pack("<I",x)

def key(parcel, i):
    need(0 <= i < 4096 and 0 <= parcel < 1<<20, "bad physical key")
    return f"0x{(parcel<<12|i):08x}"

def coordinates(raw, i=0):
    return struct.unpack_from("<iiH",raw,i)

def load_previous(repo):
    p=repo/DEP
    src=p.read_bytes()
    need(digest(src)==DEP_SHA,"wrong immutable navigation helper")
    spec=spec_from_file_location("_omega012_successor",p)
    mod=module_from_spec(spec)
    sys.modules[spec.name]=mod
    exec(compile(src,str(p),"exec"),vars(mod))
    return mod

def path_oracle(nodes, links, root):
    """Bellman–Ford over a fixed, finite local-control state graph."""
    nodes=set(nodes)
    need(root in nodes,"invalid independent seed")
    for source,target,weight in links:
        need(source in nodes and target in nodes,"numeric graph escapes independent scope")
        need(0 < weight <= 66535,"unqualified numerical frontier weight")
    best={root:0}
    for _ in range(len(nodes)-1):
        before=dict(best)
        for source, target, weight in links:
            if source in before:
                trial=before[source]+weight
                need(trial < U32,"unqualified numerical frontier score")
                if trial < best.get(target,U32):
                    best[target]=trial
        if best==before:
            break
    return best

def twin_path(nodes, links, root, depth):
    """Find distinct genuine histories for one reached edge-state."""
    nodes=set(nodes)
    adj=defaultdict(list)
    for src,dst,c in links:
        need(src in nodes and dst in nodes and c>0,"invalid competing path relation")
        adj[src].append((dst,c))
    queue=deque([(root,tuple(),0)])
    known=defaultdict(dict)
    while queue:
        at,past,cost=queue.popleft()
        if at!=root:
            known[at].setdefault(cost,past)
        if len(past) < depth:
            for to,w in adj[at]:
                if to!=root and to not in past:
                    queue.append((to,past+(to,),cost+w))
        need(len(queue)<4096,"unsupported path-control extent")
    for k in sorted(known):
        if len(known[k])>=2:
            costs=sorted(known[k])
            a,b=costs[0],costs[-1]
            if len(known[k][a])>=2 and len(known[k][b])>=2:
                return known[k][a],a,known[k][b],b
    return None

def phase_binding(n):
    """Relate genuine nonprivileged fragments to the normal numerical caller."""
    import pypcode
    c=pypcode.Context("SuperH4:LE:32:default")
    atbase=0xfd1000
    def get(a,s):
        return n.nav[a-atbase:a-atbase+s]
    checks={
      0x010AB544:("jsr","@r0"),0x010AB552:("bsr","0x10ac04c"),
      0x010AC7D4:("mov.l","@(0xc,r5),r3"),0x010AC7D6:("mov.l","r3,@(0x24,r4)"),
      0x010AC574:("mov.l","@(0x10,r3),r3"),0x010AC58C:("mov.l","r1,@r13"),
      0x010AC000:("mov","#0x0,r3"),0x010AC008:("mov.l","r2,@(0x14,r4)"),
      0x010AC01C:("mov.w","r0,@(0x24,gbr)"),
      0x010AB742:("mov.l","@(0x24,r9),r2"),0x010AB744:("add","r13,r2"),
      0x010AB778:("mov.l","r8,@r13"),0x010AB77C:("mov.l","r3,@(0xc,r13)"),
      0x010AB924:("mov.l","r3,@(0x10,r13)"),0x010AB968:("jsr","@r0"),
      0x010ABE5E:("mov.l","r2,@(0x10,r11)"),0x010ABE78:("bsr","0x10ac030"),
      0x0107281C:("mov.l","@r4,r1"),0x01072890:("mov.w","r0,@(0x8,r3)"),
      0x0107291A:("cmp/hi","r10,r3"),0x01072934:("mov.w","r0,@(0x8,r12)"),
      0x01072B1A:("mov.w","r0,@(0x8,r1)")
    }
    for a, expect in checks.items():
        i=c.disassemble(get(a,2),base_address=a,max_instructions=1).instructions[0]
        have=(i.mnem.lower(),i.body.replace(" ","").lower())
        need(have==expect, "untouched ordinary/native caller binding at "+ hex(a))
    for a, w in ((0x010AB644,0x010AC7A0),(0x010ABA5C,0x010728B4),
                 (0x010AC0CC,0x01072A38),(0x010AC0BC,0x01041C2C)):
        need(u32(get(a,4))==w,"wrong ordinary helper reached at "+hex(a))
    return {"caller_stock_metadata":"0x010AC7A0",
      "post_policy_candidate_fields":"0x010AC508..0x010AC596",
      "node_materialization_after_unexecuted_allocator":"0x010AC000..0x010AC024",
      "parent_combine":"0x010AB742..0x010AB744",
      "node_parent_and_g":"0x010AB778..0x010AB77C",
      "priority_combine":"0x010AB920..0x010AB924",
      "actual_heap_insertion":"0x010728B4..0x01072934",
      "actual_heap_extract_mutation":"0x010727D4..0x01072890",
      "actual_heap_repair_mutation":"0x01072A38..0x01072B86",
      "actual_lower_priority_update":"0x010ABE52..0x010ABE62"}

def stock_meta(n, own, parent):
    prev=u32(own)
    need(SCRATCH < prev < SCRATCH+0x20000 and not (prev & 0xff), "not a bound caller-owned parent pointer")
    def setup(v):
        v.put(RECORD,own+POISON)
        v.put(prev,parent+POISON)
        v.put(META,bytes(0x4c)+POISON)
    _, v, events=n.leaf(b"", (0x010AC7A0,0x010AC7DA),
       {"r4":META,"r5":RECORD},0,setup=setup,budget=45,
       watch=((META,META+0x4c+16,"caller numeric route metadata"),))
    m=v.read(META,0x4c)
    need(u16(m,0x44)==u16(own,0x24) and
         u32(m,4)==u32(own,0x14) and u32(m,8)==u32(parent,0x14) and
         m[0x0c:0x18]==own[0x18:0x24] and m[0x18:0x24]==parent[0x18:0x24] and
         u32(m,0x24)==u32(own,G) and v.read(META+0x4c,16)==POISON and
         v.read(RECORD,NODE_BYTES+16)==own+POISON and v.read(prev,NODE_BYTES+16)==parent+POISON,
         "actual queue node metadata vs independent byte oracle")
    return m,v.steps

def finish_candidate(rt, pg, at, slot, mode, raw):
    """Carry actual mode-2 secondary row into pure tail; stop before loop resumes."""
    n=rt.n
    _prim,other,_orient,*_=rt.fetch(pg,at,mode)
    this=other[SIZE*slot:SIZE*(slot+1)]
    need(len(this)==SIZE,"secondary arm outside count")
    flags=u32(raw,0x30)
    def setup(v):
        v.put(RECORD,raw+POISON)
        v.put(OTHER+SIZE*slot,this+POISON)
        v.put(n.STACK+0x18,w32(OTHER+SIZE*slot))
        v.put(n.STACK+0x20,w32(0))
        v.put(n.STACK+0x28,w32(slot))
    _, v, ev=n.leaf(b"", (0x010AC508,0x010AC596),
       {"r4":flags,"r6":1,"r9":RECORD,"r13":RECORD+0x44},0,
       stop=0x010AC1DE,setup=setup,budget=70,watch=((RECORD,RECORD+76+16,"76 byte original-facing payload"),
                                                  (OTHER+SIZE*slot,OTHER+SIZE*slot+SIZE,"original opposite row")))
    produced=v.read(RECORD,76)
    flip=(flags>>22)&7==5 and (flags>>3)&15!=5
    want_flags=(flags & ~0x78)|0x30 if flip else flags
    want_tag=(u32(raw,0x44) & 0xffff88ff) | slot<<12 | (want_flags&7)<<8
    want_slot_word=0 if u32(raw,4)==0xfffffffe else u32(this,0x10)
    expected=bytearray(raw)
    for offset,word in ((0x30,want_flags),(0x34,want_slot_word),(0x44,want_tag)):
        struct.pack_into("<I",expected,offset,word)
    need(bytes(expected)==produced and v.read(RECORD+76,16)==POISON and
         v.read(OTHER+SIZE*slot,SIZE+16)==this+POISON and
         u32(v.read(n.STACK+0x20,4))==1 and v.regs()["r9"]==RECORD+76,
         "stock tail differs from untouched independent row packing")
    reads=[x["addr"] for x in ev if x["kind"]=="READ" and x["provenance"]==["original opposite row"]]
    need(reads==([] if u32(raw,4)==0xfffffffe else [OTHER+SIZE*slot+0x10]),"local/foreign word provenance")
    return produced,{"steps":v.steps,"source_class_index":(flags>>3)&15,"after_tail_class_index":(want_flags>>3)&15,
                     "local_companion_word_read":bool(reads),"category_flags_repacked":flip,
                     "bytes_sha256":digest(produced)}

def node_from_native(n, payload):
    """Actual post-allocation writes to externally-owned, guarded node memory."""
    def setup(v):
        v.put(RECORD,payload+POISON)
        v.put(CONTEXT,bytes(NODE_BYTES)+POISON)
    _,v,ev=n.leaf(b"", (0x010AC000,0x010AC024),{"r8":RECORD,"r4":CONTEXT},0,
        stop=0x010AC026,setup=setup,budget=28,
        watch=((CONTEXT,CONTEXT+NODE_BYTES+16,"guarded node"),))
    out=v.read(CONTEXT,NODE_BYTES)
    want=bytearray(NODE_BYTES)
    want[0x14:0x18]=payload[4:8]
    want[0x18:0x24]=payload[12:24]
    want[0x24:0x26]=payload[0x44:0x46]
    want[0x28:0x2c]=payload[0x48:0x4c]
    need(out==want and v.regs()["r0"]==CONTEXT and v.read(CONTEXT+NODE_BYTES,16)==POISON
         and v.read(RECORD,76+16)==payload+POISON,"native node materialization differs")
    need({x["addr"]-CONTEXT for x in ev if x["kind"]=="WRITE"}=={0,4,0x14,0x18,0x1c,0x20,0x24,0x28},
         "typed stock node fields were not actually written")
    return out,v.steps

def add_parent_cost(n, meta, cost):
    def setup(v):
        v.put(META,meta)
    _,v,_=n.leaf(b"", (0x010AB742,0x010AB744),{"r9":META,"r13":cost},0,
       stop=0x010AB746,setup=setup,budget=5)
    total=v.regs()["r2"]
    need(total==u32(meta,0x24)+cost<U32,"stock cumulative arithmetic")
    return total,v.steps

def stock_link(n, raw, parent, score, heuristic_input=0):
    """Parent/g and f=g+h writer with numerical h, never an OS/route service."""
    def attach(v):
        v.put(CONTEXT,raw+POISON)
        v.put(n.STACK+0x1c,w32(score))
    _, v, _=n.leaf(b"", (0x010AB778,0x010AB77C),{"r8":parent,"r13":CONTEXT},0,
       stop=0x010AB77E,setup=attach,budget=6)
    first=v.read(CONTEXT,NODE_BYTES)
    def priority(v):
        v.put(CONTEXT,first+POISON)
        v.put(n.STACK+0x1c,w32(score))
    _, z, ev=n.leaf(b"", (0x010AB920,0x010AB924),{"r12":heuristic_input,"r13":CONTEXT},0,
       stop=0x010AB926,setup=priority,budget=6,
       watch=((CONTEXT,CONTEXT+NODE_BYTES+16,"node priority"),))
    out=z.read(CONTEXT,NODE_BYTES)
    want=bytearray(raw)
    for offset,value in ((0,parent),(G,score),(PRIOR,score+heuristic_input)):
        struct.pack_into("<I",want,offset,value)
    need(out==want and score+heuristic_input<U32 and v.read(CONTEXT+NODE_BYTES,16)==POISON
         and z.read(CONTEXT+NODE_BYTES,16)==POISON and
         [(a["addr"],a["value"]) for a in ev if a["kind"]=="WRITE"]==[(CONTEXT+PRIOR,score+heuristic_input)],
         "native arithmetic g/f or parent output")
    return out,v.steps+z.steps

def lower_priority(n, raw, score):
    def setup(v):
        v.put(CONTEXT,raw+POISON)
    _, v, _=n.leaf(b"", (0x010ABE52,0x010ABE62),{"r11":CONTEXT,"r12":score},0,
        stop=0x010ABE6E,setup=setup,budget=14)
    out=v.read(CONTEXT,NODE_BYTES)
    expected=bytearray(raw)
    need(score < u32(raw,G) <= u32(raw,PRIOR) < U32,"not a real decrease")
    struct.pack_into("<II",expected,G,score,score+u32(raw,PRIOR)-u32(raw,G))
    need(out==expected and v.read(CONTEXT+NODE_BYTES,16)==POISON,
         "stock decrease preserves f-g numeric distinction")
    return out,v.steps

def model_mutation(order, pri, op, who):
    """Imperative independent route-priority heap; includes observed tie policy."""
    a=list(order)
    def up(i):
        while i:
            p=(i-1)//2
            if pri[a[p]]<=pri[a[i]]:
                break
            a[i],a[p]=a[p],a[i]
            i=p
    def down(i):
        while (left:=2*i+1)<len(a):
            right=left+1
            j=right if right<len(a) and pri[a[right]]<pri[a[left]] else left
            if pri[a[i]]<pri[a[j]]:
                break
            a[j],a[i]=a[i],a[j]
            i=j
    if op=="push":
        a.append(who)
        up(len(a)-1)
    elif op=="pop":
        need(bool(a),"no active root")
        last=a.pop()
        if a:
            a[0]=last
            down(0)
    elif op=="decrease":
        i=a.index(who)
        if i and pri[who]<pri[a[(i-1)//2]]:
            up(i)
        else:
            # Native reheapifier chooses no downward path for equal non-root
            # parent cases only when a strictly larger parent was selected.
            down(i)
    else:
        raise ValueError("unrecognized independent queue mutation")
    return a

class Frontier:
    def __init__(self, n, capacity=CAP):
        need(1<=capacity<=CAP,"bounded caller queue")
        self.n=n;self.capacity=capacity
        self.arr=bytes(4*capacity);self.head=struct.pack("<IHH",SLOTS,0,capacity)
        self.nodes={};self.operations=[];self.stopped=[]
        self.maximum=0
    def add_node(self, raw):
        need(len(raw)==NODE_BYTES,"bad numeric node extent")
        a=SCRATCH+0x100*(1+len(self.nodes))
        need(a < SCRATCH+0x20000,"numerical workspace exhausted")
        self.nodes[a]=raw
        return a
    def order(self):
        return list(struct.unpack_from("<"+"I"*u16(self.head,4),self.arr))
    def mutate(self, op, ptr=0, boundary=None):
        has=self.order()
        mutation={"push":((0x010728B4,0x01072934),0x01072936),
                  "pop":((0x010727D4,0x01072890),0x01072892),
                  "decrease":((0x01072A38,0x01072B86),0x01072B88)}
        cut, stop=mutation[op]
        boundary_real=(op=="pop" and not has) or (op=="push" and len(has)>=self.capacity)
        need((boundary is not None)==boundary_real,"unchecked caller queue limit")
        if boundary_real: stop=0x010727F0 if op=="pop" else 0x010728D4
        if not boundary_real:
            if op=="push": need(ptr not in has,"duplicate queue insertion")
            if op=="decrease": need(ptr in has,"repair outside active frontier")
            expect=model_mutation(has,{k:u32(v,PRIOR) for k,v in self.nodes.items()},op,ptr)
        else: expect=has
        before=dict(self.nodes)
        def setup(v):
            v.put(Q,self.head+POISON)
            v.put(SLOTS,self.arr+POISON)
            for a,b in before.items():
                v.put(a,b+POISON)
        watches=((Q,Q+8+16,"queue header"),(SLOTS,SLOTS+len(self.arr)+16,"queue pointers"))
        _, v, ev=self.n.leaf(b"",cut,{"r4":Q,"r5":ptr},0,
               stop=stop,setup=setup,budget=550,
               watch=watches+tuple((a,a+NODE_BYTES+16,"caller numeric nodes") for a in before))
        returned=v.read(Q,8)
        array=v.read(SLOTS,len(self.arr))
        used=u16(returned,4)
        need(used <= self.capacity,"stock left active frontier outside owner extent")
        after=list(struct.unpack_from("<"+"I"*used,array))
        need(u32(returned)==SLOTS and u16(returned,6)==self.capacity and
             v.read(Q+8,16)==v.read(SLOTS+len(self.arr),16)==POISON and
             expected_equal(after,expect) and array[4*used:]==self.arr[4*used:],
             "independent stock priority heap bytes differ")
        outcome=None
        if op=="pop" and not boundary_real:
            outcome=u32(v.read(self.n.STACK-36,4))
            need(outcome==has[0] and all(u32(before[outcome],PRIOR)<=u32(before[x],PRIOR) for x in has),
                 "native pre-return root not an independently eligible minimum")
        for a,raw in before.items():
            item=v.read(a,NODE_BYTES)
            need(item[:8]+item[10:]==raw[:8]+raw[10:] and v.read(a+NODE_BYTES,16)==POISON,
                 "heap modified non-index route node bytes")
            if a in after:
                need(u16(item,8)==after.index(a),"stock reindexed a physical frontier location incorrectly")
            self.nodes[a]=item
        self.head,self.arr=returned,array
        self.maximum=max(self.maximum,len(after))
        sample=[op,stop,v.steps,len(has),len(after),None if outcome is None else u32(before[outcome],PRIOR)]
        (self.stopped if boundary_real else self.operations).append(sample)
        if boundary_real:
            need(not any(a["kind"]=="WRITE" for a in ev),"empty/full guard touched candidate/heap")
        return outcome

def expected_equal(a,b):
    return a==b and len(a)==len(set(a))

def checked_adjacency(old, rt, pg, root, radius):
    # Uses the independent raw-table model over the *whole* original parcel,
    # bounded by BFS depth zero from an actual supplied edge-state.
    def links(st):
        at,inc=st
        if at not in pg.heads or not pg.admit(at,rt.n.tables,rt.speeds):
            counts["unsupported_local_head"]+=1
            return
        head=pg.heads[at]
        a=pg.slot(at,inc)
        parent=pg.local_far(head[a])
        if parent is None or pg.target_tuples(at).count(pg.local[parent])!=1:
            counts["non_unique_local_predecessor_scope"]+=1
            return
        mask,_=rt.turn.oracle(rt.turn.source_arms(head,pg.edges),a)
        for slot,(e,side) in enumerate(head):
            if e==inc:
                counts["same_incoming_edge_explicit_scope_omission"]+=1
                continue
            if mask>>slot&1:
                counts["nonself_excluded_local_filter"]+=1
                negatives.append((st,slot))
                continue
            far=pg.local_far((e,side))
            if far is None:
                counts["foreign_stop_held"]+=1
                continue
            if far==at or old.road_class(pg.edges[e][0])==9:
                counts["self_loop_or_class9_scope_omission"]+=1
                continue
            yield ((far,e),slot)
    counts=Counter()
    negatives=[]
    queue=deque([root]);depth={root:0}; graph={}
    while queue:
        st=queue.popleft()
        if depth[st] >=radius:
            continue
        graph[st]=sorted(links(st),key=lambda x:x[1])
        for t,s in graph[st]:
            if t not in depth:
                depth[t]=depth[st]+1
                queue.append(t)
    need(3 <= radius <= 4 and 4 <= len(depth) <= 64,"unsupported exact original scope")
    return depth,graph,negatives,dict(sorted(counts.items()))

def init_original(old, rt, pg, cfg, mode):
    _p, destination, edge, first, middle, inc, _=cfg
    # Numeric component fixture: actual entrance of the previous edge in this
    # original parcel; there is no live destination or path before the seed.
    parent_slot=pg.slot(first,inc)
    orientation=rt.fetch(pg,first,mode)[2]
    partial,_=old.emit_core(rt,pg,first,mode,orientation,parent_slot)
    tail,_=finish_candidate(rt,pg,first,parent_slot,mode,partial)
    parent,_=node_from_native(rt.n,tail)
    need(u32(parent,0x14)==pg.p<<12|middle, "previous exact S5 endpoint misses seed junction")
    prev,_=old.actual_predecessor(rt,pg,first,middle,inc,mode)
    s=pg.slot(middle,edge)
    seed,claim=old.one_cut(rt,pg,middle,mode,prev,s,inc)
    need(seed is not None and claim["native_gate_passed"],"actual original seed outgoing arm held")
    packed,_=finish_candidate(rt,pg,middle,s,mode,seed)
    root,_=node_from_native(rt.n,packed)
    need(u32(root,0x14)==pg.p<<12|destination,"incorrect authentic seed endpoint")
    return parent,root,claim["numeric_partial_candidate_only"]["candidate_record_sha256"]

def mode_control(old,rt,pg,cfg,mode,radius):
    root=(cfg[1],cfg[2])
    depth,adj,negatives,counts=checked_adjacency(old,rt,pg,root,radius)
    links=[]
    for src, opts in adj.items():
        for target, slot in opts:
            f,_,_,_,length=pg.edges[target[1]]
            _,cost,_=old.predicted_cost(f,length,*rt.n.tables[mode][1:])
            links.append((src,target,cost))
    independent=path_oracle(depth,links,root)
    need(set(independent)==set(depth),"the exact original state-graph was not completely reached")
    known={(a,b):v for a,b,v in links}
    q=Frontier(rt.n)
    parent,r,seed_sha=init_original(old,rt,pg,cfg,mode)
    parent_id=q.add_node(parent)
    rr,init_steps=stock_link(rt.n,r,parent_id,0)
    root_id=q.add_node(rr)
    q.mutate("push",root_id)
    node_of={root:root_id}; state_of={root_id:root}
    scores={root:0}
    paths={root:None}
    payloads={}
    extracted=[]
    phase_counts=Counter()
    edges_receipts=[]
    real_excluded=None
    old_filtered_candidates=0
    while q.order():
        p=q.mutate("pop")
        st=state_of[p]
        at, inc=st
        node=q.nodes[p]
        meta,steps=stock_meta(rt.n,node,q.nodes[u32(node)])
        phase_counts["actual_node_to_next_meta"]+=1
        need(u32(meta,4)==pg.p<<12|at and u32(meta,0x24)==scores[st],
             "real next metadata lost physical extent or actual cumulative score")
        if at in pg.heads:
            near=pg.local_far(pg.heads[at][pg.slot(at,inc)])
            need(near is not None and coordinates(meta,0x18)==pg.local[near] and
                 coordinates(meta,0xc)==pg.local[at],"actual queue parent tuple does not follow physical edges")
        phase_counts["metadata_steps"]+=steps
        extracted.append((scores[st],st))
        if real_excluded is None:
            reject=next((slot for at_st,slot in negatives if at_st==st),None)
            if reject is not None:
                r,obs=old.one_cut(rt,pg,at,mode,meta[0x18:0x24],reject,inc)
                need(r is None and not obs["native_gate_passed"],"locally excluded actual arm escaped")
                real_excluded={"specific_stock_blocked_arm":True,"physical_S4":key(pg.p,at),
                    "excluded_slot":reject,"mask":obs["native_local_exclusion_bits"]}
        for to,slot in adj.get(st,()):
            partial, obs=old.one_cut(rt,pg,at,mode,meta[0x18:0x24],slot,inc)
            need(partial is not None and obs["native_gate_passed"] and
                 u32(partial,0)==pg.p<<12|to[1] and u32(partial,4)==pg.p<<12|to[0],
                 "actual native candidate diverges from physical next state")
            old_filtered_candidates+=1
            finished, tail=finish_candidate(rt,pg,at,slot,mode,partial)
            base, material=node_from_native(rt.n,finished)
            cost=u32(finished,0x28)
            need(cost==known[st,to] and coordinates(base,0x18)==pg.local[to[0]],
                 "retained full native numerical cut differs from independent original wire score")
            total,add=add_parent_cost(rt.n,meta,cost)
            phase_counts["post_policy_packing_steps"]+=tail["steps"]
            phase_counts["node_materialization_steps"]+=material
            phase_counts["cumulative_native_steps"]+=add
            phase_counts["flag_class_changes_in_final_tail"]+=tail["category_flags_repacked"]
            payloads[st,to]=base,cost
            if total >= scores.get(to,U32):
                phase_counts["avoided_inferior_or_equal_queue_replacement"]+=1
                continue
            raw,link=stock_link(rt.n,base,p,total)
            phase_counts["actual_parent_and_priority_writes"]+=1
            phase_counts["link_steps"]+=link
            if to in node_of:
                old_id=node_of[to]
                need(old_id in q.order(),"a settled node improved under a positive numeric scope")
                q.nodes[old_id]=raw[:8]+q.nodes[old_id][8:10]+raw[10:]
                q.mutate("decrease",old_id)
            else:
                z=q.add_node(raw)
                node_of[to]=z
                state_of[z]=to
                q.mutate("push",z)
            scores[to]=total
            paths[to]=st
            edges_receipts.append([key(pg.p,to[1]),key(pg.p,to[0]),digest(finished),cost,total])
    need(scores==independent and [g for g,v in extracted]==sorted(independent.values()),
         f"frontier mismatch in original parcel {pg.p}, mode {mode}")
    need(not negatives or real_excluded is not None, "recorded original exclusion was not executed")
    for k,value in scores.items():
        if k!=root:
            a=paths[k]
            need(u32(q.nodes[node_of[k]])==node_of[a] and
                 scores[a]+known[a,k]==value,"stock node parent relation does not reproduce minimum score")
    chosen=min((u for u in depth if depth[u]==max(depth.values())),key=lambda u:(scores[u],u))
    node_id=node_of[chosen]
    inferred=[]
    for _ in range(len(scores)):
        if node_id==root_id:
            break
        need(node_id in state_of,"numeric path escaped evidence")
        st=state_of[node_id]
        inferred.append((key(pg.p,st[1]),key(pg.p,st[0]),u32(q.nodes[node_id],G)))
        node_id=u32(q.nodes[node_id])
    else:
        raise ValueError("numeric parent chain contains a loop")
    twins=twin_path(depth,links,root,radius+1)
    tie_count=len(extracted)-len(set(a for a,b in extracted))
    profile={"original_parcel":pg.p,"original_raw_parcel_sha256":digest(pg.raw),"mode":mode,
      "source_seed_candidate_sha256":seed_sha,"root_initial_numeric_link_steps":init_steps,
      "bounded_graph_depth":radius,"bounded_states":len(depth),"bounded_nonnegative_relations":len(links),
      "source_coverage_or_road_access_not_inferred":True,
      "all_physical_states_match_independent_bellman_ford":True,"all_heap_bytes_match_independent_oracle":True,
      "actual_native_candidate_records":old_filtered_candidates,"genuine_blocked_arm":real_excluded,
      "same_score_items_in_native_extractions":tie_count,
      "maximum_frontier_size":q.maximum,"native_operation_counts":dict(sorted(Counter(a[0] for a in q.operations).items())),
      "heap_order_evidence_sha256":digest(blob(q.operations)),"stock_partial_branch_counts":dict(sorted(phase_counts.items())),
      "scope_omissions":counts,"headed_path_from_native_parent_pointers_only":list(reversed(inferred)),
      "emitted_edge_path_sha256":digest(blob(edges_receipts))}
    fixture = (root, q.nodes[root_id], q.nodes[parent_id], payloads, twins)
    return profile,fixture

def original_foreign_boundary(old,rt):
    # Original mode-2 projection marks both of these arms as foreign. Carry
    # their stock sentinel through the normal numeric tail and node writer.
    pg=rt.page(90)
    at,previous,inc,mode=0,5,251,1
    origin,_=old.actual_predecessor(rt,pg,previous,at,inc,mode)
    evidence=[]
    for edge in (252,12):
        slot=pg.slot(at,edge)
        side=pg.heads[at][slot][1]
        _foreign_idx,foreign,typ=pg.ends_at(edge,1-side)
        need(foreign,"pinned detached foreign fixture is unexpectedly local")
        partial,obs=old.one_cut(rt,pg,at,mode,origin,slot,inc)
        need(partial is not None and obs["native_gate_passed"] and
             obs["numeric_partial_candidate_only"]["foreign_sentinel_fffffffe"],
             "ordinary foreign arm was not emitted")
        packed,tail=finish_candidate(rt,pg,at,slot,mode,partial)
        record,steps=node_from_native(rt.n,packed)
        need(u32(record,0x14)==0xfffffffe and coordinates(record,0x18)==typ and
             not tail["local_companion_word_read"] and u32(packed,0x34)==0,
             "foreign edge crossed the explicit offline provider boundary")
        evidence.append({"physical_S5":key(pg.p,edge),"physical_source_S4":key(pg.p,at),
            "stock_candidate_tail_sha256":digest(packed),"stock_route_node_sha256":digest(record),
            "stock_node_materialization_steps":steps,"stock_prescribed_unresolved_key":"0xfffffffe",
            "stock_local_opposite_word_read":False,"enqueued_or_resolved_as_local":False})
    return evidence

def negative_capacity(rt, src):
    q=Frontier(rt.n,capacity=1)
    current=q.add_node(src)
    other=q.add_node(src)
    q.mutate("pop",boundary="genuine empty branch")
    q.mutate("push",current)
    q.mutate("push",other,boundary="genuine grow-required branch")
    need(q.mutate("pop")==current and not q.order(),"capacity controls differ")
    q.mutate("pop",boundary="empty after genuine mutation")
    return {"genuine_guard_states":[{"kind":row[0],"stopped_at":f"0x{row[1]:08x}","steps":row[2],
             "before_count":row[3],"after_count":row[4],"allocator_or_diagnostic_called":False}
           for row in q.stopped]}

def reversed_arrival(rt, fixture):
    """Exercise native decreased priority on two actual alternative histories."""
    root,rr,parent,payloads,twins=fixture
    if twins is None:
        return None
    near,lo,far,hi=twins
    need(near[-1]==far[-1] and lo<hi and min(len(near),len(far))>=2,"not a weaker authentic path")
    q=Frontier(rt.n)
    p=q.add_node(parent)
    # Scratch pointer for metadata-only tests here is a private explicit ABI
    # address, not an object created by the original route allocator.
    row,_=stock_link(rt.n,rr,p,0)
    first=q.add_node(row)
    def follow(path, goal):
        at=root
        ptr=first
        for to in path:
            a=q.nodes[ptr]
            meta,_=stock_meta(rt.n,a,q.nodes[u32(a)])
            before,w=payloads[at,to]
            total,_=add_parent_cost(rt.n,meta,w)
            after,_=stock_link(rt.n,before,ptr,total)
            ptr=q.add_node(after)
            at=to
        need(u32(q.nodes[ptr],G)==goal,"independent genuine alternative path score")
        return ptr
    lower=follow(near,lo)
    higher=follow(far,hi)
    # Queue both independent actual scored candidates as competition. An
    # already materialized sibling with the low *actual* score acts as the
    # heap root; repair the high record with the exact competing value.
    need(q.nodes[lower][0x14:0x24]==q.nodes[higher][0x14:0x24],"alternate paths don't meet at exact same typed endpoint")
    # A guard candidate numerically distinct from these histories is selected
    # from their real intermediate stock records; no fabricated priority.
    reference=next((a for a,data in q.nodes.items() if a not in (lower,higher)
                    and lo < u32(data,PRIOR)<hi),None)
    if reference is None:
        reference=lower
    q.mutate("push",reference)
    q.mutate("push",higher)
    need(q.order()[0]==reference,"positive priority witness not in higher child slot")
    q.nodes[higher],steps=lower_priority(rt.n,q.nodes[higher],u32(q.nodes[lower],G))
    q.mutate("decrease",higher)
    root_after=q.order()[0]
    reference_priority=u32(q.nodes[reference],PRIOR)
    if lo<reference_priority:
        need(root_after==higher,"genuine strict lower priority did not bubble up")
    else:
        need(root_after==reference and reference_priority==lo,"genuine equal priority moved on strict compare")
    order=[q.mutate("pop"),q.mutate("pop")]
    need([u32(q.nodes[a],PRIOR) for a in order]==sorted([lo,reference_priority]),
         "native repair pop changed actual candidate priority order")
    return {"actual_original_unequal_alternative_histories":True,"costlier_first_input_g":hi,
            "competing_input_g":lo,"other_active_native_record_priority":reference_priority,
            "strict_heap_bubble_observed":root_after==higher,
            "native_decrease_scalar_steps":steps,"same_typed_endpoint":True,
            "caller_chose_offline_arrival_order":True,
            "native_heap_mutations_trace_sha256":digest(blob(q.operations)),
            "new_parent_link_in_update_not_claimed":True}

def run(repo, modules, original):
    git=["git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"]
    need(subprocess.check_output(git,text=True,timeout=30).strip()==BASE,
         "wrong exact OMEGA 011 revision")
    old=load_previous(repo)
    rt=old.Runtime(repo,modules,original)
    old.caller_linkage(rt.n)
    abi=phase_binding(rt.n)
    output=[];repair=[];limits=None
    for cfg in SCOPE:
        pg=rt.page(cfg[0])
        for mode in cfg[-1]:
            result, fixture=mode_control(old,rt,pg,cfg,mode,4)
            output.append(result)
            if limits is None:
                limits=negative_capacity(rt,fixture[1])
            r=reversed_arrival(rt,fixture)
            if r:
                repair.append({"mode":mode,"original_parcel":pg.p,**r})
    need(repair and limits and any(x["genuine_blocked_arm"] is not None for x in output) and
         any(len(x["headed_path_from_native_parent_pointers_only"])>=4 for x in output),
         "independent original paths did not exercise substantive frontier controls")
    return {"schema":"omega012-stock-frontier-v1", "base_commit":BASE,
       "release":"BLOCKER 001 / NO_GO","original_BeNeLux_iso_sha256":rt.original_sha,
       "original_MP0_sha256":digest(rt.mp0),"stock_fingerprints":rt.n.stock_fingerprints,
       "original_caller_binding":abi,"local_original_components":output,
       "decrease_priority_actual_score_controls":repair,"queue_capacity_boundaries":limits,
       "exact_original_foreign_fail_closed":original_foreign_boundary(old,rt),
       "native_policy_or_live_provider_executed":False,"native_real_allocator_or_system_context":False,
       "route_calculation_or_SetDestination":False,"only_bounded_host_graph_uses_native_component_queue":True,
       "gates_promoted":[]}

def main():
    p=ArgumentParser(description=__doc__)
    for a in ("repo","modules","original"):
        p.add_argument("--"+a,type=Path,required=True)
    a=p.parse_args()
    try:
        print(json.dumps(run(a.repo,a.modules,a.original),indent=2,sort_keys=True))
    except (OSError,ValueError,KeyError,IndexError,struct.error,subprocess.SubprocessError) as e:
        p.exit(2,f"OMEGA 012 NAV HOLD: {e}\n")

if __name__=="__main__":
    main()
