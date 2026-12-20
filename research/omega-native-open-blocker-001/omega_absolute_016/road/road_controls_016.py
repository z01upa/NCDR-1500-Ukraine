#!/usr/bin/env python3
"""Detached stock numeric differentials on valid, independently decoded fictional pages."""
from collections import Counter
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import struct
import sys

import author_road_016 as a
import road_readback_016 as rb

ENTRY = "research/omega-native-open-blocker-001/omega_absolute_014/road/author_turn_014.py"
ENTRY_SHA = "9463c482eeee985ed18c6fb09c93a7f19246c2aea454c8244f997bcb121ecc3c"
SENTINEL = 0xfffffffe
MODE = 1

# Hand reviewed independent oracle, not calculated by the compiler.
PAIR = frozenset({("JOIN","FEED","N"),("JOIN","FEED","RED"),
                  ("JOIN","N","FEED"),("JOIN","N","FEED_ALT"),
                  ("JOIN","N","FORK"),("JOIN","N","RED"),
                  ("BLOW","BLUE","B_SPUR"),("CJ","GREEN","C_WRONG")})
DIRECTION = frozenset({("JOIN","FEED","RED"),("JOIN","FEED_ALT","RED"),
                       ("JOIN","N","RED"),("JOIN","FORK","RED"),("JOIN","BLUE","RED"),
                       ("CJ","C_THROUGH","GREEN"),("CJ","C_WRONG","GREEN")})
HISTORY_A = ("B_SPUR","B_LINK","GREEN")
HISTORY_B = ("BLUE","B_LINK","GREEN")


def require_failure(fn, want):
    try:
        fn()
    except ValueError as e:
        a.need(want in str(e),"wrong negative boundary: "+str(e))
        return str(e)
    raise ValueError("negative accepted: "+want)


def flip(raw, at, xor):
    return raw[:at] + bytes([raw[at]^xor]) + raw[at+1:]


def offline_controls(g, cases):
    a.need(set(g.pair)==PAIR and set(g.markers)=={("RED",0),("GREEN",1)},"named source oracle drift")
    a_pages, binding, decoded = cases["A"]
    b_pages, b_binding, _ = cases["B"]
    a.need(binding["revision_sha256"]!=b_binding["revision_sha256"] and
           all(a_pages[p]!=b_pages[p] for p in a_pages),"physical layouts did not move all revisions")
    vulnerable=next(o for o in binding["owners"] if o["edge"]=="GREEN" and o["part"]=="C")
    vpos=rb.uint16(a_pages["C"],20)+14*vulnerable["ordinal"]+1
    unilateral=dict(a_pages,C=flip(a_pages["C"],vpos,1))
    fail_a=require_failure(lambda:rb.image(unilateral,g.source,"A"),"reciprocal typed copy")
    fail_b=require_failure(lambda:rb.exact_binding(b_pages,binding),"stale physical revision")
    bypass=deepcopy(g.source)
    unresolved=next(r for r in bypass["records"] if r["original"]["id"]==3010)
    unresolved["binding"]=["BJ",["B_LINK",1],["GREEN",0]]
    fail_c=require_failure(lambda:a.graph(bypass),"must not be projected")
    conflict=deepcopy(g.source)
    row=next(r for r in conflict["records"] if r["original"]["id"]==3003)
    changed=deepcopy(row)
    changed["kind"]="no_turn"
    changed["original"]["id"]=3019
    changed["original"]["tags"]["restriction"]="no_straight_on"
    conflict["records"].append(changed)
    fail_d=require_failure(lambda:a.graph(conflict),"only-turn target is vetoed")
    wrong=deepcopy(g.source)
    row=next(r for r in wrong["records"] if r["original"]["id"]==3000)
    row["binding"][2][1]=1
    fail_e=require_failure(lambda:a.graph(wrong),"exact incident typed ends")
    fail_f=require_failure(lambda:rb.image(dict(a_pages,B=b_pages["B"]),g.source,"A"),
                           "belongs to a different revision")
    def walk(nodes, edges, start, path):
        for label in path:
            _,x,y,*_=edges[label]
            a.need(start in (x,y),"invalid history control chain")
            start=y if start==x else x
            yield nodes[start][0]
    wa=list(walk(g.nodes,g.edges,"B_DROP",HISTORY_A))
    wb=list(walk(g.nodes,g.edges,"JOIN",HISTORY_B))
    a.need(wa==wb==["BLOW","BJ","CJ"] and HISTORY_A[-2:]==HISTORY_B[-2:] and
           all(r["binding"] is None for r in g.ledger if not r["status"].endswith("-projected")),
           "unsupported history no longer demonstrates nonrepresentability")
    return {"held_history_a":HISTORY_A,"control_history_b":HISTORY_B,
            "shared_last_pair":HISTORY_A[-2:],"held_history_not_projected":True,
            "negative_controls":{"unilateral_marker":fail_a,"binding_wrong_revision":fail_b,
                                 "via_way_projection":fail_c,"only_turn_conflict":fail_d,
                                 "wrong_incidence":fail_e,"mixed_binary_set":fail_f},
            "source_bindings_complete":len(g.ledger)==len(g.source["records"])}


def u32(data, pos=0):
    return struct.unpack_from("<I",data,pos)[0]


def projected(rt,g,succ,typ,pages,decoded):
    rt.norms.clear()
    rt.outputs.clear()
    built={}
    for part,pg in decoded[0].items():
        raw=pages[part]
        inc=typ.parse_page(raw)
        a.need(not inc.issues and not inc.blocked and sum(inc.good)==sum(map(len,pg.heads.values())),
               "separate OMEGA012 incidence parser disagrees")
        s4,rows=rt.j.wire_rows(raw)
        a.need(dict(rt.j.heads(s4,rows))==pg.heads,"pinned S4 continuation reader disagrees")
        tags=lambda seq:tuple((x,y,z&0xffff) for x,y,z in seq)
        built[part]=succ.Page(g.source["parcels"][part],raw,pg.heads,rows,tags(pg.local),tags(pg.remote))
    return built


def tuple_at(rt,pg,h,e,side,mode=MODE):
    slot=pg.slot(h,e)
    body=rt.fetch(pg,h,mode)[0]
    pos=52*slot+28+12*side
    return body[pos:pos+12]


def observe(rt,succ,delta,pages,decoded):
    _,owners,_,_,edge_names,head_names,_,peers=decoded
    names=(edge_names,head_names)
    stats=Counter()
    fwd,rev,cost={},{},{}
    for p,pg in pages.items():
        for h,arms in pg.heads.items():
            node=names[1][p][h]
            primary,secondary,orient,_,_=rt.fetch(pg,h,MODE)
            t=delta.terms(pg,h)
            frows,rrows,_=delta.numeric_rows(t)
            for i,(e,side) in enumerate(arms):
                label=names[0][p][e]
                for m in range(4):
                    raw=rt.fetch(pg,h,m)[0]
                    cost[node,label,m]=rb.uint16(raw,52*i+12)
                    stats["cost_reads"]+=1
                n,foreign,remote=pg.ends_at(e,1-side)
                if foreign:
                    s=secondary[52*i:52*(i+1)]
                    raw8,no8,_,_=rt.j.project(rt.n,rt.norms[pg.p],pg.p,h,8,MODE)
                    mode8=raw8[52*(8+i):52*(9+i)]
                    a.need(no8==len(arms) and u32(s)==u32(mode8)==SENTINEL and
                           succ.typed(s,4)==succ.typed(mode8,4)==remote,
                           "native far key or signed tuple no longer at external sentinel")
                    p2, e2 = peers[p,e]
                    n2,far2,tuple2=pages[p2].ends_at(e2,1-side)
                    a.need(not far2 and tuple2==remote,"independent typed receiving copy differs")
                    stats["mode2_mode8_external_pairs"]+=1
                else:
                    p2,e2,n2=p,e,n
                prior=tuple_at(rt,pages[p2],n2,e2,1-side)
                chosen,state,_=succ.find_anchor(rt,pg,h,MODE,prior)
                a.need(chosen==i and state[:2]==orient,"native matcher chose a different typed incidence")
                stats["typed_anchor_matches"]+=1
                for direction,row,target in ((1,frows[i],fwd),(0,rrows[i],rev)):
                    bits,_,loads=delta.checked_dispatch(rt,state,primary,i,direction,row,t)
                    stats["dispatches"]+=1
                    stats["direction_reads"]+=loads
                    for k,(nex,_) in enumerate(arms):
                        ok,_=succ.run_gate(rt.n,k,bits)
                        a.need(ok==bool(not row&(1<<k)),"actual stock gate vs raw branch row")
                        target[node,label,names[0][p][nex]]=ok
                        stats["gates"]+=1
    return fwd,rev,cost,stats


def exact_chain(rt,succ,pgs,decoded,wire,binding,source):
    """Four actual partial candidates; two crossings reconstructed by offline binding."""
    _,_,_,_,edge_names,head_names,_,peers=decoded
    p="A"
    ni={q:{n:h for h,n in nn.items()} for q,nn in head_names.items()}
    ei={q:{label:k for k,label in nn.items()} for q,nn in edge_names.items()}
    start,h,previous_edge=ni[p]["WEST"],ni[p]["JOIN"],ei[p]["FEED"]
    previous,_=succ.actual_predecessor(rt,pgs[p],start,h,previous_edge,MODE)
    negative=[]
    positives=[]
    queue=[("JOIN","BLUE",("RED","N")),("BLOW","B_LINK",("B_SPUR",)),
           ("BJ","GREEN",()),("CJ","C_THROUGH",("C_WRONG",))]
    for name, edge, blocked in queue:
        pg=pgs[p]
        a.need(head_names[p][h]==name,"chain arrived at wrong head")
        for rejected in blocked:
            slot=pg.slot(h,ei[p][rejected])
            cut,log=succ.one_cut(rt,pg,h,MODE,previous,slot,previous_edge)
            a.need(cut is None and not log["native_gate_passed"],"local veto emitted a partial candidate")
            negative.append([name,rejected,log["native_local_exclusion_bits"]])
        physical=ei[p][edge]
        slot=pg.slot(h,physical)
        side=pg.heads[h][slot][1]
        raw,log=succ.one_cut(rt,pg,h,MODE,previous,slot,previous_edge)
        a.need(raw is not None and log["native_gate_passed"] and u32(raw)==pg.p<<12|physical,
               "kept path did not emit its actual partial physical candidate")
        near=tuple_at(rt,pg,h,physical,side)
        n,foreign,far=pg.ends_at(physical,1-side)
        p2,e2=peers[p,physical] if foreign else (p,physical)
        if foreign:
            signed=(*far[:2],far[2] if far[2]<32768 else far[2]-65536)
            received=rb.resolve_peer(wire,source,binding,expected_revision=binding["revision_sha256"],
                                     part=p,s5_key=u32(raw),local_side=side,far_xyz=signed)
            a.need((received["physical_owner"]["part"],received["physical_owner"]["ordinal"])==(p2,e2),
                   "revision-bound offline peer differs from physical target")
        nxt=pgs[p2]
        h,ext,typed=nxt.ends_at(e2,1-side)
        a.need(not ext and far==typed and (n==h if not foreign else True) and
               u32(raw,4)==(SENTINEL if foreign else nxt.p<<12|h),
               "local candidate target or unresolved sentinel differs")
        receiving=tuple_at(rt,nxt,h,e2,1-side)
        a.need(raw[12:24]==receiving,"stock-produced distant and received typed bytes differ")
        positives.append({"head":name,"edge":edge,"receiver":head_names[p2][h],"source_part":p,
                          "target_part":p2,"physical_s5":u32(raw),"native_far_key":u32(raw,4),
                          "seam_locally_bound_offline":foreign,"record_sha256":rb.digest(raw),
                          "typed_boundary_sha256":rb.digest(receiving)})
        previous_edge,previous,p = e2,near,p2
    a.need([q["edge"] for q in positives]==["BLUE","B_LINK","GREEN","C_THROUGH"] and
           positives[-1]["receiver"]=="CEND","chain proof drifted")
    return {"partial_candidates":positives,"explicitly_vetoed_candidates":negative,
            "stock_provider_used":False,"stock_final_route_proven":False,
            "full_route_or_driving_permission":False}


def native_controls(repo,modules,g,variants,is_fixture):
    path=repo/ENTRY
    b=path.read_bytes()
    a.need(rb.digest(b)==ENTRY_SHA,"pinned detached numeric helper changed")
    spec=spec_from_file_location("_omega016_road_pinned_014",path)
    helper=module_from_spec(spec)
    sys.modules[spec.name]=helper
    exec(compile(b,str(path),"exec"),vars(helper))
    succ=helper.exact_helper(repo,"omega_absolute_011/navigation/native_successor_011.py","_omega016_road_succ")
    delta=helper.exact_helper(repo,"omega_absolute_013/road/turn_delta_013.py","_omega016_road_delta")
    typ=helper.exact_helper(repo,"omega_absolute_012/road/typed_incidence_012.py","_omega016_road_typ")
    rt=helper.helper_runtime(succ.load_turn(repo),succ,repo,modules)
    reports,stats={},Counter()
    for physical, cases in variants.items():
        observations={}
        for variant,(raw,binding,decoded) in cases.items():
            pgs=projected(rt,g,succ,typ,raw,decoded)
            observations[variant]=observe(rt,succ,delta,pgs,decoded)
            stats.update(observations[variant][-1])
            if variant=="MIXED" and is_fixture:
                chain=exact_chain(rt,succ,pgs,decoded,raw,binding,g.source)
        initial=observations["BASE"]
        summary={}
        for variant,(forward,reverse,cost,counts) in observations.items():
            lose=lambda after,before:{q for q,ok in before.items() if ok and not after[q]}
            gain=lambda after,before:{q for q,ok in before.items() if not ok and after[q]}
            added_f=lose(forward,initial[0])
            added_r=lose(reverse,initial[1])
            a.need(not gain(forward,initial[0]) and not gain(reverse,initial[1]) and cost==initial[2],
                   "new rule lifted an exclusion or changed local costs")
            if is_fixture:
                pf=PAIR if variant in ("TURNS","MIXED") else set()
                df=DIRECTION if variant in ("MARKERS","MIXED") else set()
                a.need(added_f==pf|df and added_r=={(h,b,a) for h,a,b in pf},
                       "stock gate differs from the independent mixed-policy oracle")
            summary[variant]={"new_forward_vetoes":sorted(added_f),"new_reverse_vetoes":sorted(added_r),
                              "costs_unchanged_in_all_four_modes":True,"counts":dict(counts)}
        reports[physical]={"comparisons":summary,"seam_candidate_control":chain if is_fixture else None}
    if is_fixture:
        a.need(all(reports["A"]["comparisons"][v]["new_forward_vetoes"]==
                   reports["B"]["comparisons"][v]["new_forward_vetoes"] and
                   reports["A"]["comparisons"][v]["new_reverse_vetoes"]==
                   reports["B"]["comparisons"][v]["new_reverse_vetoes"] for v in observations),
               "physical permutation changed named semantics")
    return {"scope":"detached unmodified numeric consumer only", "layouts":reports,"totals":dict(stats),
            "source_fingerprints":rt.n.stock_fingerprints,"live_external_provider":False}
