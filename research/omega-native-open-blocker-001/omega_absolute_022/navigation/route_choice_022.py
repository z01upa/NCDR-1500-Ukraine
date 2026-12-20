"""Independent shortest-choice certificate for an already read-back *fictional* O21 MP0.
Never an OEM criterion. No constructor accepts OSM, arbitrary weights, or street coordinates.
"""
from __future__ import annotations
from collections import defaultdict
from heapq import heappop, heappush
from itertools import count
import route_scale_021 as v21

START,END=(),(None,)
MAX_STATES=131072
MAX_RELAX=2097152
MAX_PREFIX=262144

def certify(graph,source_claim,target_claim,*,max_states=MAX_STATES,max_relax=MAX_RELAX,max_prefix=MAX_PREFIX):
    """Check strict turns, including ordered held turns. Return up to two simple exact witnesses.
    Positive weights suffice for the shortest-walk DAG; if it cannot establish the
    simple-path optimum, return HELD rather than issuing a uniqueness/absence verdict.
    """
    if type(graph) is not v21.RouteGraph:
        raise ValueError("exact decoded held RouteGraph required")
    if not all(type(x) is int and 0<x<=hi for x,hi in ((max_states,MAX_STATES),(max_relax,MAX_RELAX),(max_prefix,MAX_PREFIX))):
        raise ValueError("unsupported certificate bound")
    g=graph
    if source_claim not in g.anchors or target_claim not in g.anchors:
        raise ValueError("unknown S8 claim in this edition")
    s,t=g.anchors[source_claim],g.anchors[target_claim]
    r={"schema":"omega022-shortest-choice-v1",**g.identity,"scope":v21.SCOPE,"status":v21.NO_GO,
       "native_route_calculation":False,"live_atlas":False,"stored_units":None,"alternatives":[],
       "source":source_claim,"target":target_claim,"classification":None,"work":{}}
    def stop(verdict):
        r["classification"]=verdict
        return r
    if g.unknown:
        return stop("HELD_UNLOCATED_SOURCE_CONDITION")
    def open_arc(a):
        return (a.edge not in g.hold_edges and g.nodes[a.head] not in g.hold_nodes and
                g.nodes[a.tail] not in g.hold_nodes)
    if s["edge"]==t["edge"] and s["offset"]==t["offset"]:
        if any(open_arc(a) for a in g.on[s["edge"]]):
            r["stored_units"]=0
            return stop("COINCIDENT_POSITION")
        return stop("NO_ADMISSIBLE_STRICT_WALK")
    # Re-derive legal movements, independently of O21's _moves, _context, ranking
    # and predecessor traces. Store at most max(length(pattern))-1 past edges.
    length=max((len(v) for v in g.patterns),default=1)-1
    def outgoing(state):
        if state==START:
            arcs=g.on[s["edge"]]
            prev=None
            trail=()
        else:
            n,prev,trail=state
            arcs=g.out[n]
        for a in arcs:
            token=a.edge
            if not open_arc(a):
                continue
            if prev is not None:
                turn=(g.nodes[a.head],prev,token)
                if prev==token or turn in g.hard or turn in g.hold_turns:
                    continue
            path=trail+(token,)
            if any(len(pattern)<=len(path) and path[-len(pattern):]==pattern for pattern in g.patterns):
                continue
            lo=s["offset"] if state==START else (a.length if a.side else 0)
            if token==t["edge"]:
                reach=state!=START or ((lo>t["offset"]) if a.side else (lo<t["offset"]))
            else:
                reach=False
            if state!=START and token==s["edge"] and not reach:
                continue
            hi=t["offset"] if reach else (0 if a.side else a.length)
            units=(lo-hi) if a.side else (hi-lo)
            if units<=0: continue
            yield ((END if reach else (a.tail,token,path[-length:] if length else ())),
                   (token,a.side,lo,hi),units)

    dist={START:0}
    pr=defaultdict(list)
    serial=count()
    q=[(0,next(serial),START)]
    popped=[]
    transitions=0
    while q:
        cost,_,state=heappop(q)
        if dist[state]!=cost: continue
        popped.append(state)
        if state==END: break
        for nxt,tok,w in outgoing(state):
            transitions+=1
            if transitions>max_relax: return stop("HELD_WORK_BOUND")
            new=cost+w
            old=dist.get(nxt)
            if old is None or new<old:
                if old is None and len(dist)>=max_states: return stop("HELD_WORK_BOUND")
                dist[nxt]=new
                pr[nxt]=[(state,tok)]
                heappush(q,(new,next(serial),nxt))
            elif new==old:
                pr[nxt].append((state,tok))
    r["work"]={"states":len(dist),"strict_transitions":transitions,"prefix_arcs":0}
    if END not in dist: return stop("NO_ADMISSIBLE_STRICT_WALK")
    # In contrast to choosing a single predecessor, preserve all optimal
    # predecessors, then prune those which cannot reach the optimum at END.
    reachable={END}
    links=defaultdict(list)
    for st in reversed(popped):
        if st not in reachable: continue
        for p,tok in pr.get(st,()):
            reachable.add(p)
            links[p].append((tok,st))
    for edges in links.values():
        edges.sort(key=lambda pair:pair[0])
        if len({pair[0] for pair in edges})!=len(edges):
            raise ValueError("one logical direction has multiple successor states")
    # Canonical logical ordering does not use A/B physical ordinals.
    stack=[iter(links[START])]
    prefix=[]
    at=[]
    seen=set()
    while stack:
        choice=next(stack[-1],None)
        if choice is None:
            stack.pop()
            if at:
                seen.remove(at.pop())
                prefix.pop()
            continue
        tok,nxt=choice
        r["work"]["prefix_arcs"]+=1
        if r["work"]["prefix_arcs"]>max_prefix:
            r["alternatives"]=[]
            return stop("HELD_WORK_BOUND")
        if nxt!=END:
            vertex=nxt[0]
            if vertex not in seen:
                seen.add(vertex); at.append(vertex); prefix.append(tok)
                stack.append(iter(links[nxt]))
        else:
            seq=prefix+[tok]
            rows=[g.arcs[e,d].row(lo,hi) for e,d,lo,hi in seq]
            check={**g.identity,"schema":v21.SCHEMA,"release":v21.NO_GO,"scope":v21.SCOPE,
                   "source":g._anchor(s),"target":g._anchor(t),"rows":rows,"status":v21.FOUND,
                   "clipped_stored_metric_units":dist[END],"native_RouteCalculation":False,
                   "native_route_finalization":False}
            g.check_path(check)
            r["alternatives"].append(rows)
            if len(r["alternatives"])==2: break
    if not r["alternatives"]:
        return stop("HELD_SHORTEST_WALKS_HAVE_NO_SIMPLE_WITNESS")
    r["stored_units"]=dist[END]
    return stop("MULTIPLE_SIMPLE_SHORTEST" if len(r["alternatives"])==2 else "UNIQUE_SIMPLE_SHORTEST")
