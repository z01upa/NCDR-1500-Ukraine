"""Independent diagnostic validator on already directed, typed edges. No OEM cost or road permission."""
from __future__ import annotations
import argparse, collections, hashlib, json, sys
from pathlib import Path

UNIT=1_000_000
def need(x,msg):
    if not x: raise ValueError(msg)
def canonical(v):return json.dumps(v,ensure_ascii=False,separators=(',',':'),sort_keys=True,allow_nan=False).encode()
def named(s):return type(s) is str and bool(s)
def check_policy(p):
    need(isinstance(p,dict) and p.get('schema')=='omega025/edge-policy/1','unsupported policy')
    for k in ('edges','rules','holds'):need(isinstance(p.get(k),list),'missing '+k)
    need(type(p.get('coverage_complete')) is bool,'coverage flag required')
    edges={}
    for e in p['edges']:
        need(set(e)=={'key','source','target','status'} and all(named(e[k]) for k in ('key','source','target')),'bad directed edge')
        need(e['key'] not in edges and e['status'] in ('CONTROL','SOURCE_ONLY','DENY','UNKNOWN'),'bad edge identity/status')
        edges[e['key']]=e
    ids=set(); by_first=collections.defaultdict(list)
    for r in p['rules']:
        need(set(r)=={'id','mode','ordered_edges'} and named(r['id']) and r['id'] not in ids,'bad rule identity');ids.add(r['id'])
        ls=r['ordered_edges'];need(r['mode'] in ('NO','ONLY') and isinstance(ls,list) and len(ls)>=2 and all(named(k) and k in edges for k in ls),'invalid ordered rule')
        need(all(edges[a]['target']==edges[b]['source'] for a,b in zip(ls,ls[1:])),'disconnected rule')
        by_first[ls[0]].append((r['id'],r['mode'],tuple(ls)))
    blocked=collections.defaultdict(set)
    for h in p['holds']:
        need(set(h)=={'id','edges','reason'} and named(h['id']) and named(h['reason']) and isinstance(h['edges'],list) and len(h['edges'])>0,'invalid hold')
        for k in h['edges']:
            need(k in edges,'hold edge outside policy');blocked[k].add((h['id'],h['reason']))
    return edges,by_first,blocked

def validate(policy,request):
    """NO_BLOCKER_IN_SCOPE is never a travel permission. Start/end measure fraction in travel direction."""
    es,starts,holds=check_policy(policy)
    need(set(request)=={'schema','complete_history','legs'} and request['schema']=='omega025/sequence/1' and type(request['complete_history']) is bool and isinstance(request['legs'],list) and request['legs'],'missing sequence or starting-history declaration')
    reasons=[]; active=[];prev=None; prev_end=None
    def add(level,reason,step,**kw):reasons.append(dict(level=level,reason=reason,step=step,**kw))
    if not policy['coverage_complete']:add('HELD','SOURCE_OR_POLICY_COVERAGE_NOT_CERTIFIED',0)
    if not request['complete_history']:add('HELD','PRIOR_HISTORY_NOT_SPECIFIED',0)
    for i,leg in enumerate(request['legs']):
        need(set(leg)=={'edge','start','end'} and named(leg['edge']) and all(type(leg[k]) is int for k in ('start','end')) and 0<=leg['start']<leg['end']<=UNIT,'invalid leg interval')
        k=leg['edge'];e=es.get(k)
        if e is None:
            add('HELD','UNKNOWN_DIRECTED_EDGE',i);active=[];prev=None;prev_end=None;continue
        if i and (prev is None or prev['target']!=e['source'] or prev_end!=UNIT or leg['start']!=0):
            add('HELD','DISCONNECTED_TYPED_ENDPOINT_OR_PARTIAL_SPLICE',i);active=[]
        if e['status']=='DENY':add('BLOCKED','DECLARED_EDGE_DENIAL',i)
        elif e['status']=='UNKNOWN':add('HELD','UNKNOWN_EDGE_SEMANTICS',i)
        for rid,reason in sorted(holds.get(k,())):add('HELD',reason,i,rule=rid)
        # Keep overlapping prefixes alive (including repeated starts on cycles).
        only={seq[j] for _,mode,seq,j in active if mode=='ONLY'}
        no={seq[j] for _,mode,seq,j in active if mode=='NO' and j==len(seq)-1}
        conflict=len(only)>1 or bool(only&no)
        if conflict:add('HELD','CONFLICTING_ACTIVE_RULES',i)
        nxt=[]
        for rid,mode,seq,j in active:
            if k!=seq[j]:
                if mode=='ONLY' and not conflict:add('BLOCKED','LEFT_MANDATORY_ORDERED_CHAIN',i,rule=rid)
            elif j==len(seq)-1:
                if mode=='NO' and not conflict:add('BLOCKED','COMPLETED_PROHIBITED_ORDERED_CHAIN',i,rule=rid)
            else:nxt.append((rid,mode,seq,j+1))
        nxt.extend((rid,mode,seq,1) for rid,mode,seq in starts.get(k,()))
        active=nxt;prev=e;prev_end=leg['end']
    level={r['level'] for r in reasons}
    return dict(schema='omega025/sequence-result/1',status='BLOCKED' if 'BLOCKED' in level else 'HELD' if 'HELD' in level else 'NO_BLOCKER_IN_SCOPE',
                reasons=reasons,legs=len(request['legs']),pending_prefixes=len(active),policy_sha256=hashlib.sha256(canonical(policy)).hexdigest(),scope='Submitted directed sequence only; all movement/partial-interval coordinates are logical, not physical indices.',road_permissions_granted=0,native_route=False,release='BLOCKER 001 / NO_GO')

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('command',choices=['validate']);p.add_argument('policy');p.add_argument('sequence');a=p.parse_args()
    result=validate(*[json.loads(Path(f).read_text(encoding='utf8')) for f in (a.policy,a.sequence)])
    print(json.dumps(result,sort_keys=True,ensure_ascii=False))
if __name__=='__main__':main()
