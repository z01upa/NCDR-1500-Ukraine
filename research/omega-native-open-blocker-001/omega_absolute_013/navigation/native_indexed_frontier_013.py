"""Bounded unchanged Siemens route index + heap over an exact original map.

No route policy, live allocator, provider, firmware, OS, or destination call.
The original index decides duplicate admission and ordinary numeric meeting
in a separately identified caller-owned, bounded component experiment.
"""
from __future__ import annotations

from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import json
import struct
import subprocess
import sys

BASE = "ba7a065e29b121d5e3042fecd96a658ebe558119"
PREV = Path("research/omega-native-open-blocker-001/omega_absolute_012/navigation/native_frontier_012.py")
PREV_SHA = "462eb3ccab8a0fbd4c0addbe89f12cb6f25a14bd8407748599adbff1527fbc6e"
LOOK, ADD, REMOVE = (0x01072BBC, 0x01072D6C), (0x01072D70, 0x01072DF4), (0x01072DF8, 0x01072EB2)
DIV = ((0x00FF88B0, 0x00FF88B6), (0x01FC3C24, 0x01FC3CC2))
GLOB, BUCKET, CAND, META = 0x010F77C0, 0x17803000, 0x17803400, 0x17803800
BUF, FRAME, NODE, G = 0x17803C00, 0x17804000, 0x44, 0x0C
GUARD, U32 = b"\xba\x3e\x71\xd2"*4, 0xffffffff
PLAN = ((0,0), (1,1))


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(b):
    return sha256(b).hexdigest()


def stable(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def u32(b, off=0):
    return struct.unpack_from("<I", b, off)[0]


def u16(b, off=0):
    return struct.unpack_from("<H", b, off)[0]


def w32(a):
    return struct.pack("<I", a)


def word(b, offset, value):
    return b[:offset] + w32(value) + b[offset+4:]


def typed(b, off):
    return struct.unpack_from("<iih", b, off)


def selector(current, dest, side):
    """Independent ordinary initial bucket calculation; not key equality."""
    x, y, _ = current if side else dest
    other_x, _, other_tag = dest if side else current
    return ((y << (x & 0xf)) + other_x + other_tag) & U32


def load_012(repo):
    p = repo / PREV
    data = p.read_bytes()
    require(digest(data) == PREV_SHA, "wrong byte-identical OMEGA 012 navigation dependency")
    spec = spec_from_file_location("_omega013_parent", p)
    m = module_from_spec(spec)
    sys.modules[spec.name] = m
    exec(compile(data, str(p), "exec"), vars(m))
    return m


def bindings(n):
    import pypcode
    context = pypcode.Context("SuperH4:LE:32:default")
    def raw(a, num):
        i = a - 0xfd1000
        return n.nav[i:i+num]
    paths = {
       0x010AB6DA: ("mov.l", "0x10ab8e4,r0"),
       0x010AB6DC: ("mov", "r11,r5"),
       0x010AB6DE: ("mov", "r10,r6"),
       0x010AB6E0: ("jsr", "@r0"),
       0x010AB6E2: ("mov", "r9,r4"),
       0x010AB6EC: ("mov", "r0,r12"),
       0x010AB746: ("tst", "r12,r12"),
       0x010AB9E4: ("mov.l", "r8,@r12"),
       0x010ABA14: ("bsr", "0x10abbe0"),
       0x010AB978: ("mov.l", "@(r0,r11),r5"),
       0x010AB97C: ("jsr", "@r0"),
       0x010AB97E: ("mov", "r13,r4"),
    }
    for address, expected in paths.items():
        inst = context.disassemble(raw(address, 2),base_address=address,max_instructions=1).instructions[0]
        require((inst.mnem.lower(),inst.body.lower().replace(" ","")) == expected,
                f"unchanged normal navigation caller binding: {address:#x}")
    for addr, wanted in ((0x010AB8E4,LOOK[0]),(0x010ABA48,ADD[0]),
                         (0x01072E48,GLOB),(0x01072E4C,DIV[0][0]),
                         (0x01072FE8,GLOB),(0x01072FEC,DIV[0][0])):
        require(u32(raw(addr,4)) == wanted, f"wrong stock leaf literal: {addr:#x}")
    require(u32(raw(0x00FF88B8,4)) == 0x010D7068 and
            u32(n.data,0x68) == DIV[1][0], "wrong original ordinary remainder leaf")
    return {"lookup_call":"0x010AB6DA..0x010AB6E2",
            "result_branch":"0x010AB742..0x010AB74E",
            "ordinary_existing_strict_g_and_parent":"0x010AB98E..0x010AB9E4",
            "opposite_side_branch_stopped_before_context_read":"0x010ABA10",
            "unexecuted_opposite_side_handler":"0x010ABBE0",
            "post_heap_uses_lookup_scalar":"0x010AB976..0x010AB97E",
            "insert_lookup_remove": [f"{cut[0]:#010x}" for cut in (ADD,LOOK,REMOVE)],
            "ordinary_unsigned_remainder":"0x00ff88b0 -> 0x01fc3c24"}


def mark_direction(n, node, side):
    """Replay the exact normal successor flag writer (input is queue side)."""
    require(side in (0,1), "unsupported route side")
    def setup(v):
        v.put(BUF, node + GUARD)
        v.put(n.STACK+0x28,w32(1-side))
    _,v,_ = n.leaf(b"", (0x010AB936,0x010AB962), {"r13":BUF}, 0, stop=0x010AB964,
                     setup=setup,budget=24)
    new = v.read(BUF,NODE)
    flags = u16(node,0x24)
    expected = flags|0x42 if side else (flags|1)&0xffbf
    require(new[:0x24]+new[0x26:] == node[:0x24]+node[0x26:] and
            v.read(BUF+NODE,16)==GUARD and u16(new,0x24)==expected,
            "stock node search direction branch disagrees")
    return new


class NativeIndex:
    """A caller supplies bounded, guarded buffers; stock SH-4 owns mutations."""
    def __init__(self, n, nodes, count=7):
        require(1 <= count <= 31, "unqualified local bucket extent")
        self.n, self.nodes, self.count = n, nodes, count
        self.header = word(word(bytes(0x60),8,count),0x5c,BUCKET)
        self.table = bytes(count * 4)
        self.log = []

    def chain(self, slot):
        require(0 <= slot < self.count,"bucket outside owner table")
        a = u32(self.table,4*slot)
        seen = []
        while a:
            require(a in self.nodes and a not in seen, "stock index left bounded, acyclic ownership")
            seen.append(a)
            a = u32(self.nodes[a],4)
        return seen

    def _leaf(self, cut, abi, meta=None, candidate=None):
        before=dict(self.nodes)
        def setup(v):
            v.put(GLOB,self.header+GUARD)
            v.put(BUCKET,self.table+GUARD)
            for a, b in before.items():
                v.put(a,b+GUARD)
            if meta is not None:
                v.put(META,meta+GUARD)
            if candidate is not None:
                v.put(CAND,candidate+GUARD)
        watch = ((DIV[1][0],DIV[1][1],"stock ordinary unsigned remainder"),
                 (CAND,CAND+76,"candidate scalar"),(BUCKET,BUCKET+len(self.table),"bucket table"))
        _,v,ev=self.n.leaf(b"",cut,abi,0,allowed=DIV,setup=setup,budget=1200,watch=watch)
        require(v.read(GLOB,len(self.header)+16)==self.header+GUARD and
                v.read(BUCKET+len(self.table),16)==GUARD and
                all(v.read(a+NODE,16)==GUARD for a in before), "index escaped owner buffers")
        require(v.read(META,len(meta)+16)==meta+GUARD if meta is not None else True, "lookup mutated source context")
        require(v.read(CAND+76,16)==GUARD if candidate is not None else True, "lookup escaped candidate payload")
        return v, ev

    def endpoint(self,p):
        return typed(self.nodes[p],0x18)

    def pair(self,p):
        return self.endpoint(u32(self.nodes[p])), self.endpoint(p)

    def locate(self, meta, candidate, side):
        require(len(meta)==0x4c and len(candidate)==76 and side in (0,1), "invalid ordinary lookup input extent")
        current, dest = typed(meta,0xc), typed(candidate,0xc)
        scalar = selector(current,dest,side)
        cached = u32(candidate,0x40)
        require(not cached or cached==scalar, "stale typed candidate cache")
        slot = scalar % self.count
        chain = self.chain(slot)
        exact=[]; meet=[]
        for ptr in chain:
            endpoints = self.pair(ptr)
            direction = (u16(self.nodes[ptr],0x24)>>6)&1
            if endpoints == (current,dest) and direction == side:
                exact.append(ptr)
            if endpoints == (dest,current) and direction != side:
                meet.append(ptr)
        # The independent bounded state reference never inserts duplicates
        # on the same side. If both sides meet, normal lookup prefers own.
        require(len(exact) <= 1 and len(meet) <= 1, "ambiguous numeric fixture")
        expect = (exact or meet or [0])[0]
        v, ev = self._leaf(LOOK,{"r4":META,"r5":CAND,"r6":side},meta,candidate)
        actual = v.regs()["r0"]
        require(actual == expect and v.read(CAND,76)==word(candidate,0x40,scalar) and
                v.read(BUCKET,len(self.table))==self.table and
                all(v.read(p,NODE)==b for p,b in self.nodes.items()),
                "stock typed lookup differs from independent ordered-endpoint identity")
        reads = [z["addr"] for z in ev if z["kind"]=="READ" and z["provenance"]==["bucket table"]]
        require(reads==[BUCKET+4*slot],"stock remainder did not select independently expected bucket")
        cache_writes = [z["value"] for z in ev if z["kind"]=="WRITE" and z["addr"]==CAND+0x40]
        require(cache_writes==([] if cached else [scalar]),"stock candidate scalar cache provenance")
        label = "exact" if exact else "meeting" if meet else "occupied_miss" if chain else "empty_miss"
        self.log.append(["lookup",slot,actual,label,chain.index(actual) if actual else None,v.steps,scalar])
        return actual, u32(v.read(CAND,76),0x40), label

    def mutate(self, p, value=0, *, remove=False):
        require(p in self.nodes, "no real local index node")
        pair = self.pair(p)
        direction = (u16(self.nodes[p],0x24)>>6)&1
        scalar = selector(*pair,direction)
        require(not value or value==scalar, "cached index operand skew")
        slot = scalar % self.count
        chain = self.chain(slot)
        require(p in chain if remove else p not in chain and not u32(self.nodes[p],4),
                "unqualified local index mutation")
        expected_nodes=dict(self.nodes)
        expected_table=self.table
        if remove:
            i = chain.index(p)
            successor = u32(self.nodes[p],4)
            if i: expected_nodes[chain[i-1]] = word(self.nodes[chain[i-1]],4,successor)
            else: expected_table = word(self.table,4*slot,successor)
            expected_nodes[p] = word(self.nodes[p],4,0)
        else:
            expected_nodes[p] = word(self.nodes[p],4,chain[0] if chain else 0)
            expected_table = word(self.table,4*slot,p)
        v,_ = self._leaf(REMOVE if remove else ADD,{"r4":p,"r5":value})
        require(v.regs()["r0"]==0 and v.read(BUCKET,len(self.table))==expected_table and
                all(v.read(a,NODE)==b for a,b in expected_nodes.items()),
                "stock bucket/link mutation differs byte-for-byte from independent reference")
        self.table=v.read(BUCKET,len(self.table))
        self.nodes.update((a,v.read(a,NODE)) for a in expected_nodes)
        self.log.append(["remove" if remove else "insert",slot,p,len(chain),bool(value),v.steps,
                         chain.index(p) if remove else None])


def admission(n, nodes, meta, candidate, current, match, side):
    """Actual incumbent branch on the returned node; never call its services.

    For an own-side incumbent, executes the score comparison and real
    predecessor write. For a reverse meeting, stops before the first BSR
    to an allocating counterpart consumer. A miss stops before allocation.
    """
    require(current in nodes and side in (0,1) and (not match or match in nodes),
            "checked caller-owned route node ABI")
    cost=u32(candidate,0x28)
    total=u32(meta,0x24)+cost
    require(0 < cost <= 66535 and total < U32, "unqualified ordinary incumbent trial")
    before=nodes.get(match,bytes(NODE))
    opposite=bool(match and ((u16(before,0x24)>>6)&1)!=side)
    if not match: label,stop="new",0x010AB750
    elif opposite: label,stop="meeting",0x010ABA10
    elif total >= u32(before,G): label,stop="held",0x010AB656
    else: label,stop="better",0x010AB9E6
    def setup(v):
        v.put(META,meta+GUARD)
        v.put(CAND,candidate+GUARD)
        v.put(FRAME,w32(4<<side)+GUARD)
        v.put(current,nodes[current]+GUARD)
        if match:
            v.put(match,before+GUARD)
    _,v,events=n.leaf(b"", (0x010AB742,0x010AB74E),
            {"r9":META,"r11":CAND,"r13":cost,"r12":match,"r10":side,"r8":current,"r14":FRAME},
            0,stop=stop,allowed=((0x010AB98E,0x010ABA16),),setup=setup,budget=80,
            watch=((match,match+NODE,"matched numeric node"),) if match else ())
    require(u32(v.read(n.STACK+0x1c,4))==total and
            v.read(META,len(meta)+16)==meta+GUARD and v.read(CAND,76+16)==candidate+GUARD,
            "stock lookup-result branch changed input or trial score")
    writes=[(a["addr"],a["value"]) for a in events if a["kind"]=="WRITE"]
    if match:
        expected=word(before,0,current) if label=="better" else before
        require(v.read(match,NODE+16)==expected+GUARD and
                writes==([(match,current)] if label=="better" else []),
                "native precedence write not exactly limited to genuine lower g")
        nodes[match]=v.read(match,NODE)
    return label,total,v.steps


def indexed_improvement(prior, rt, parent, root_record, root, payloads, twins, side):
    """Force only arrival order of two genuine paths, leaving index ownership native."""
    if twins is None:
        return None
    fast,lo,slow,hi=twins
    require(fast[-1]==slow[-1] and lo<hi,"missing unequal authentic histories")
    n=rt.n
    q=prior.Frontier(n)
    idx=NativeIndex(n,q.nodes)
    donor=q.add_node(parent)
    rooted,_=prior.stock_link(n,root_record,donor,0)
    r=q.add_node(mark_direction(n,rooted,side))
    q.mutate("push",r)
    idx.mutate(r)
    arrival=[]
    def follow(path):
        current,st=r,root
        for target in path:
            candidate=payloads[st,target]
            record=q.nodes[current]
            meta,_=prior.stock_meta(n,record,q.nodes[u32(record)])
            got,scalar,cls=idx.locate(meta,candidate,side)
            old_g=u32(q.nodes[got],G) if got else None
            old_priority=q.order()
            old_table=idx.table
            action,total,steps=admission(n,q.nodes,meta,word(candidate,0x40,scalar),current,got,side)
            if action=="new":
                base,_=prior.node_from_native(n,candidate)
                attached,_=prior.stock_link(n,base,current,total)
                new=q.add_node(mark_direction(n,attached,side))
                q.mutate("push",new)
                idx.mutate(new,scalar)
                got=new
            elif action=="better":
                lowered,_=prior.lower_priority(n,q.nodes[got],total)
                q.nodes[got]=lowered
                q.mutate("decrease",got)
                require(idx.table==old_table and q.order().index(got)<=old_priority.index(got) and
                        u32(lowered)==current,"native existing-node repair lost parent, index, or priority")
            elif action=="held":
                require(old_g==total and u32(q.nodes[got])==current,
                        "authentic shared-prefix fixture contends with another path")
            else:
                raise ValueError("unexpected opposite meeting in one-sided arrival fixture")
            arrival.append([action,cls,got,old_g,total,steps])
            current,st=got,target
        return current
    expensive=follow(slow)
    require(u32(q.nodes[expensive],G)==hi,"incorrect longer original history score")
    size=q.order()
    expensive_parent=u32(q.nodes[expensive])
    reduced=follow(fast)
    require(reduced==expensive and u32(q.nodes[reduced],G)==lo and arrival[-1][:5]==
            ["better","exact",expensive,hi,lo] and u32(q.nodes[reduced])!=expensive_parent and
            q.order().count(expensive)==1,
            "cheaper real arrival did not repair same indexed node and update predecessor")
    result=[q.mutate("pop") for _ in range(len(q.order()))]
    require([u32(q.nodes[a],G) for a in result]==sorted(u32(q.nodes[a],G) for a in result),
            "native priority order not repaired")
    return {"actual_original_costlier_then_cheaper":[hi,lo],
            "same_indexed_node_and_single_heap_slot":True,"native_parent_pointer_changed":True,
            "actual_admissions_in_control":dict(sorted(Counter(a[0] for a in arrival).items())),
            "queue_entries_before_cheaper_history":len(size),
            "stock_arrival_index_heap_sha256":digest(stable([arrival,idx.log,q.operations])),
            "arrival_order_is_laboratory_control":True}


def raw_candidate(prior, old, rt, pg, at, slot, mode, side):
    """An actual original arm projection; this does not assert a turn passes."""
    part,_=old.emit_core(rt,pg,at,mode,rt.fetch(pg,at,mode)[2],slot,search_side=side)
    data,_=prior.finish_candidate(rt,pg,at,slot,mode,part)
    return data


def directed_original_frontier(prior, old, rt, pg, cfg, mode, side):
    n=rt.n
    root=(cfg[1],cfg[2])
    depth,adj,_,cuts=prior.checked_adjacency(old,rt,pg,root,4)
    independent={}
    for state, candidates in adj.items():
        for target,_ in candidates:
            f,_,_,_,ln=pg.edges[target[1]]
            independent[state,target]=old.predicted_cost(f,ln,*n.tables[mode][1:])[1]
    best=prior.path_oracle(depth,[(a,b,w) for (a,b),w in independent.items()],root)
    require(set(best)==set(depth),"incomplete independent graph scope")

    q=prior.Frontier(n)
    idx=NativeIndex(n,q.nodes)
    parent,raw_root,seed_sha=prior.init_original(old,rt,pg,cfg,mode)
    # The preceding seed is an independently decoded original incoming arm.
    # Serialize that same arm with the actual current queue direction bit.
    seed=raw_candidate(prior,old,rt,pg,cfg[4],pg.slot(cfg[4],cfg[2]),mode,side)
    root_from_side,_=prior.node_from_native(n,seed)
    require(root_from_side[0x14:0x24]==raw_root[0x14:0x24],"seed side changed original endpoint")
    ancestor=q.add_node(parent)
    rr,_=prior.stock_link(n,root_from_side,ancestor,0)
    rp=q.add_node(mark_direction(n,rr,side))
    q.mutate("push",rp)
    idx.mutate(rp)  # genuine calculation without a pre-cached scalar
    # Used only for provenance, independent oracle and receipt, never to
    # decide membership or select the existing node pointer.
    audit={rp:root}
    extracted={}
    candidates=[]
    payloads={}
    admissions=Counter()
    while q.order():
        p=q.mutate("pop")
        st=audit[p]
        at, inc = st
        raw=q.nodes[p]
        require(st not in extracted and u32(raw,0x14)==(pg.p<<12|at),
                "duplicate or non-original physical queue extraction")
        extracted[st]=u32(raw,G)
        meta,_=prior.stock_meta(n,raw,q.nodes[u32(raw)])
        require((u16(meta,0x44)>>6)&1 == side,"wrong side propagated through stock metadata")
        for target, slot in adj.get(st,()):
            partial,witness=old.one_cut(rt,pg,at,mode,meta[0x18:0x24],slot,inc)
            require(partial and witness["native_gate_passed"],"original candidate did not pass unchanged local gate")
            if side==0:
                partial,_=old.emit_core(rt,pg,at,mode,rt.fetch(pg,at,mode)[2],slot,search_side=0)
            candidate,_=prior.finish_candidate(rt,pg,at,slot,mode,partial)
            require(u32(candidate)==(pg.p<<12|target[1]) and u32(candidate,4)==(pg.p<<12|target[0])
                    and typed(candidate,0xc)==pg.local[target[0]],
                    "actual candidate lost exact original physical identity")
            have,scalar,classification=idx.locate(meta,candidate,side)
            require(not have or audit[have]==target,"typed ordinary index joined incompatible physical edge states")
            cost=u32(candidate,0x28)
            require(cost==independent[st,target],"native candidate cost disagrees with original numeric oracle")
            action,total,steps=admission(n,q.nodes,meta,word(candidate,0x40,scalar),p,have,side)
            admissions[action]+=1
            candidates.append((st,target,cost,total,classification,digest(candidate),scalar,[action,steps]))
            payloads[st,target]=candidate
            if action=="held":
                continue
            if action=="better":
                require(have in q.order(),"a settled local state improved with positive costs")
                old_node=q.nodes[have]
                updated,_=prior.lower_priority(n,old_node,total)
                require(updated[4:12]==old_node[4:12],"existing improvement lost actual index link")
                q.nodes[have]=updated
                q.mutate("decrease",have)
            elif action=="new":
                base,_=prior.node_from_native(n,candidate)
                attached,_=prior.stock_link(n,base,p,total)
                new=q.add_node(mark_direction(n,attached,side))
                audit[new]=target
                q.mutate("push",new)
                idx.mutate(new,scalar)  # consumption of bytes written at actual candidate+0x40
            else:
                raise ValueError("unexpected opposite meeting in one-sided scope")

    require(extracted==best and list(extracted.values())==sorted(best.values()) and
            len(audit)==len(extracted),"actual index/queue differ from independent original scope")
    terminal=min((k for k,d in depth.items() if d==max(depth.values())),key=lambda k:(extracted[k],k))
    p=next(a for a, st in audit.items() if st==terminal)   # evidence only
    path=[]
    for _ in range(len(audit)):
        if p==rp:
            break
        st=audit[p]
        node=q.nodes[p]
        prev=u32(node)
        require(u32(node,G)==independent[audit[prev],st]+u32(q.nodes[prev],G),
                "native predecessor link doesn't independently reproduce path cost")
        path.append([prior.key(pg.p,st[1]),prior.key(pg.p,st[0]),u32(node,G)])
        p=prev
    else:
        raise ValueError("invalid bounded native pointer chain")

    # Purge tails before heads, exercising the actual collision-next update.
    # All nodes remain mapped as caller-owned numeric records for checked reads.
    max_chain=max(len(idx.chain(i)) for i in range(idx.count))
    require(max_chain>=2,"expected actual occupied chains")
    for i in range(idx.count):
        chain=idx.chain(i)
        for p in reversed(chain):
            idx.mutate(p,remove=True)
        require(not idx.chain(i),"stock unlink left a bucket nonempty")
    require(not any(idx.table),"actual bucket cleanup incomplete")
    hits=Counter(row[3] for row in idx.log if row[0]=="lookup")
    require(hits["exact"] and hits["occupied_miss"],"original scope failed to exercise lookup/hit/collision")
    twins=prior.twin_path(depth,[(a,b,w) for (a,b),w in independent.items()],root,5)
    repair=indexed_improvement(prior,rt,parent,root_from_side,root,payloads,twins,side)
    return {"original_parcel":pg.p,"original_parcel_sha256":digest(pg.raw),
            "seed_candidate_sha256":seed_sha,"mode":mode,"search_direction_bit6":side,
            "scoped_original_states":len(best),"bound_depth":4,
            "scope_omissions":cuts,"native_lookup_by_outcome":dict(sorted(hits.items())),
            "actual_native_admission_branches":dict(sorted(admissions.items())),
            "indexed_actual_native_reparent_control":repair,
            "lookup_exact_nonhead":sum(r[0]=="lookup" and r[3]=="exact" and r[4]>0 for r in idx.log),
            "max_actual_bucket_chain":max_chain,
            "native_index_inserts":sum(r[0]=="insert" for r in idx.log),
            "native_index_unlinks":sum(r[0]=="remove" for r in idx.log),
            "native_index_unlinks_nonhead":sum(r[0]=="remove" and r[6]>0 for r in idx.log),
            "stock_heap":dict(sorted(Counter(row[0] for row in q.operations).items())),
            "stock_maximum_heap_size":q.maximum,"exact_bellman_ford_agreement":True,
            "all_verified_bucket_mutations":True,"native_index_drives_membership":True,
            "native_index_and_heap_trace_sha256":digest(stable([idx.log,q.operations])),
            "original_candidates_sha256":digest(stable(candidates)),
            "host_readback_of_stock_predecessor_pointers":list(reversed(path))}


def collision_holdout(prior, old, rt, parcel, head):
    """Equal XY aliases are real original geometry, not damaged input."""
    n=rt.n
    pg=rt.page(parcel)
    targets=pg.target_tuples(head)
    groups=[(a,b) for a in range(len(targets)) for b in range(a+1,len(targets))
            if targets[a][:2]==targets[b][:2] and targets[a][2]!=targets[b][2]]
    require(len(groups)==1,"lost exact original same-XY holdout")
    a,b=groups[0]
    e0,e1=(pg.heads[head][s][0] for s in (a,b))
    e0_far=pg.local_far(pg.heads[head][a])
    e1_far=pg.local_far(pg.heads[head][b])
    require(e0_far is not None and e1_far is not None and e0_far!=e1_far,"unqualified original XY aliases")
    side=0
    mode=0
    pa=raw_candidate(prior,old,rt,pg,head,a,mode,side)
    pb=raw_candidate(prior,old,rt,pg,head,b,mode,side)
    rev_a_side_one=raw_candidate(prior,old,rt,pg,e0_far,pg.slot(e0_far,e0),mode,1)
    rev_a_side_zero=raw_candidate(prior,old,rt,pg,e0_far,pg.slot(e0_far,e0),mode,0)
    require(typed(pa,0xc)==targets[a] and typed(pb,0xc)==targets[b] and
            typed(rev_a_side_one,0xc)==pg.local[head],"authentic alias wire identity was lost")
    aq=prior.Frontier(n)
    idx=NativeIndex(n,aq.nodes,count=1)
    parent,_=prior.node_from_native(n,pa)
    head_raw,_=prior.node_from_native(n,rev_a_side_zero)
    head_r,_=prior.stock_link(n,head_raw,aq.add_node(parent),0)
    h=aq.add_node(mark_direction(n,head_r,side))
    hm,_=prior.stock_meta(n,aq.nodes[h],parent)

    def add(data,parent,meta,direction):
        _,scalar,_=idx.locate(meta,data,direction)
        r,_=prior.node_from_native(n,data)
        r,_=prior.stock_link(n,r,parent,0)
        p=aq.add_node(mark_direction(n,r,direction))
        idx.mutate(p,scalar)
        return p,scalar

    first,ha=add(pa,h,hm,side)
    absent,hb,miss=idx.locate(hm,pb,side)
    require(not absent and miss=="occupied_miss" and ha==hb,
            "equal XY with exact same initial index scalar improperly matched")
    second,_=add(pb,h,hm,side)
    require(idx.locate(hm,pa,side)[0]==first and idx.locate(hm,pb,side)[0]==second,
            "typed alias collision chain did not preserve both originals")

    am,_=prior.stock_meta(n,aq.nodes[first],aq.nodes[h])
    found,joint_scalar,kind=idx.locate(am,rev_a_side_one,1)
    require(found==first and kind=="meeting","false negative for reversed orientation numeric meeting")
    current_on_side1=aq.add_node(mark_direction(n,aq.nodes[first],1))
    rm,_=prior.stock_meta(n,aq.nodes[current_on_side1],aq.nodes[h])
    dispatch,meeting_score,dispatch_steps=admission(n,aq.nodes,rm,word(rev_a_side_one,0x40,joint_scalar),current_on_side1,found,1)
    require(dispatch=="meeting","native caller did not select opposite-side counterpart branch")
    rejected,_,kind=idx.locate(am,rev_a_side_zero,0)
    require(not rejected and kind=="occupied_miss","same-side reversal was a false meeting")
    reverse,_=add(rev_a_side_one,first,am,1)
    require(idx.locate(hm,pa,side)[0]==first and idx.locate(am,rev_a_side_one,1)[0]==reverse,
            "same-direction exact record not preferred over stock cross-side meeting")
    idx.mutate(first,remove=True)
    require(idx.locate(hm,pa,side)[0]==reverse and idx.locate(hm,pb,side)[0]==second,
            "interior unlink lost actual alias or opposite fallback")
    idx.mutate(reverse,remove=True)
    require(not idx.locate(hm,pa,side)[0] and idx.locate(hm,pb,side)[0]==second,
            "stale removed typed branch remains findable")
    idx.mutate(second,remove=True)
    require(not idx.locate(hm,pb,side)[0] and not any(idx.table),"empty table missed cleanup")
    return {"original_parcel":parcel,"original_parcel_sha256":digest(pg.raw),
            "original_head_S4":prior.key(parcel,head),
            "two_original_S5":[prior.key(parcel,e) for e in (e0,e1)],
            "same_xy_and_ordinary_initial_scalar":True,"different_original_signed_halfword":[targets[a][2],targets[b][2]],
            "false_positive_with_equal_xy":False,"exact_index_matches_both_chain_positions":True,
            "direction_bit_controls":{"different_bit_reversed_order_numeric_meeting":True,
              "same_bit_reversed_order_rejected":True,"own_exact_preferred_to_other_side":True,
              "normal_caller_reached_opposite_side_branch_before_allocating_call":True,
              "nonroute_numeric_candidate_g":meeting_score,"ordinary_dispatch_steps":dispatch_steps,
              "after_own_unlink_other_side_still_found":True},
            "unlink_controls":{"interior_other_alias_preserved":True,"removed_key_not_discoverable":True,
              "empty_bucket_miss":True},
            "stock_calls":len(idx.log),"trace_sha256":digest(stable(idx.log))}


def run(repo, modules, original):
    head=subprocess.check_output(["git","--no-replace-objects","-C",str(repo),"rev-parse","HEAD"],text=True,timeout=30).strip()
    require(head==BASE,"wrong exact OMEGA 012 base commit")
    prior=load_012(repo)
    old=prior.load_previous(repo)
    rt=old.Runtime(repo,modules,original)
    calls=bindings(rt.n)
    components=[]
    for i,side in PLAN:
        cfg=prior.SCOPE[i]
        mode=cfg[-1][0]
        components.append(directed_original_frontier(prior,old,rt,rt.page(cfg[0]),cfg,mode,side))
    holdouts=[collision_holdout(prior,old,rt,p,h) for p,h in old.ALIASES]
    require(any(o["indexed_actual_native_reparent_control"] for o in components),
            "missing genuine indexed decrease and predecessor repair control")
    return {"schema":"omega013-native-indexed-frontier-v1","base_commit":BASE,
      "release":"BLOCKER 001 / NO_GO","gates_promoted":[],
      "original_BeNeLux_iso_sha256":rt.original_sha,"original_MP0_sha256":digest(rt.mp0),
      "omega012_dependency_sha256":PREV_SHA,"stock_fingerprints":rt.n.stock_fingerprints,
      "original_callsite_bindings":calls,"original_components":components,
      "two_original_typed_collision_holdouts":holdouts,
      "new_functional_component":"stock admission, same-node predecessor repair, cross-side numeric dispatch, linked bucket unlink",
      "bounds":"independent fixed original parcels, four-hop, no external edge or live route context",
      "native_real_allocator_or_system_context":False,"native_policy_or_live_provider_executed":False,
      "native_path_reconstruction_or_maneuvers":False,"route_calculation_or_SetDestination":False}


def main():
    p=ArgumentParser(description=__doc__)
    for k in ("repo","modules","original"):
        p.add_argument("--"+k,required=True,type=Path)
    a=p.parse_args()
    try:
        print(json.dumps(run(a.repo,a.modules,a.original),sort_keys=True,indent=2))
    except (OSError,ValueError,KeyError,IndexError,struct.error,subprocess.SubprocessError) as e:
        p.exit(2,f"OMEGA 013 NAV HOLD: {e}\n")


if __name__=="__main__":
    main()
