"""Bind one source restriction to actual directed O25 geometry edge keys, never OEM permissions."""
import argparse, collections, hashlib, json, sqlite3
from contextlib import closing
from pathlib import Path
try:from .oracle import canonical, check_policy, validate
except ImportError:from oracle import canonical, check_policy, validate

KNOWN={p+t for p in ('only_','no_') for t in ('left_turn','right_turn','straight_on','u_turn')}
BENIGN={'type','restriction','source','ref','name','note','description','created_by'}
def compile_from_db(db,rid):
    rec=db.execute('SELECT tags FROM restrictions WHERE id=?',(rid,)).fetchone()
    if not rec:raise ValueError('unknown source restriction id')
    m=dict(db.execute('SELECT k,v FROM meta'));tags=json.loads(rec[0])
    if m.get('schema')!='omega025-neutral/v1' or m.get('disposition')!='LAB_NON_DRIVABLE_NOT_MP0':raise ValueError('not neutral geometry')
    members=list(db.execute('SELECT kind,id,role,state FROM members WHERE relation_id=? ORDER BY ordinal',(rid,)))
    groups=collections.defaultdict(list)
    for k,n,r,st in members:groups[r].append((k,n))
    ways={n for k,n,r,st in members if k=='way' and st=='IN_GEOMETRY'}
    wire={}; edges={}
    for wid in sorted(ways):
        rec=db.execute('SELECT tags FROM ways WHERE id=?',(wid,)).fetchone()
        if not rec:raise ValueError('member/way mismatch')
        wt=json.loads(rec[0]); rows=list(db.execute('SELECT key,a,b FROM segments WHERE way_id=? ORDER BY ordinal',(wid,)))
        wire[wid]=rows
        for key,a,b in rows:
            for suffix,x,y in (('+',a,b),('-',b,a)):
                status='SOURCE_ONLY';ow=wt.get('oneway')
                if any(s.startswith('oneway:') for s in wt) or ow not in (None,'1','yes','true','-1','no','false','0'):status='UNKNOWN'
                elif ow in ('1','true','yes') and suffix=='-' or ow=='-1' and suffix=='+':status='DENY'
                edges[key+suffix]=dict(key=key+suffix,source=f'n{x}',target=f'n{y}',status=status)
    policy={'schema':'omega025/edge-policy/1','coverage_complete':False,'edges':list(edges.values()),'holds':[],'rules':[],
       'binding':dict(relation_id=rid,source_sha256=m['source_sha256'],geometry_sha256=m['geometry_sha256'],ordered_members_sha256=hashlib.sha256(canonical(members)).hexdigest(),disposition=None)}
    def held(why):
        policy['binding']['disposition']=why
        if edges:policy['holds'].append({'id':str(rid),'reason':why,'edges':sorted(edges)})
        return policy
    if any(st!='IN_GEOMETRY' for _,_,_,st in members):return held('INCOMPLETE_RELATION_CLOSURE')
    if tags.get('type')!='restriction' or set(tags)-BENIGN or tags.get('restriction') not in KNOWN:return held('QUALIFIED_OR_UNSUPPORTED_RELATION')
    if set(groups)!={'from','via','to'} or len(groups['from'])!=1 or len(groups['to'])!=1 or groups['from'][0][0]!='way' or groups['to'][0][0]!='way':return held('UNSUPPORTED_ROLES')
    via=groups['via'];is_node=len(via)==1 and via[0][0]=='node'
    if not (is_node or all(k=='way' for k,_ in via)):return held('MIXED_OR_UNSUPPORTED_VIA')
    chain=[groups['from'][0][1],*([n for _,n in via] if not is_node else []),groups['to'][0][1]]
    if len(set(chain))!=len(chain):return held('AMBIGUOUS_REPEATED_WAY')
    nodes={}
    for wid in chain:
        rows=wire.get(wid)
        if not rows:return held('MISSING_WAY_GEOMETRY')
        if any(a[2]!=b[1] for a,b in zip(rows,rows[1:])):return held('DISCONTIGUOUS_WAY')
        ns=[rows[0][1],*(r[2] for r in rows)]
        if len(set(ns))!=len(ns):return held('SELF_INTERSECTION_OR_LOOP_REQUIRES_ARM_EVIDENCE')
        nodes[wid]=ns
    joins=[]
    for x,y in zip(chain,chain[1:]):
        shared=set(nodes[x]).intersection(nodes[y])
        if len(shared)!=1:return held('NONUNIQUE_OR_ABSENT_TYPED_JOIN')
        a=shared.pop()
        if a not in (nodes[x][0],nodes[x][-1]) or a not in (nodes[y][0],nodes[y][-1]):return held('AMBIGUOUS_INTERIOR_ARM')
        joins.append(a)
    if is_node and joins[0]!=via[0][1]:return held('VIA_NODE_DIFFERS_FROM_TYPED_JOIN')
    f,t=chain[0],chain[-1]; seq=[wire[f][-1][0]+'+' if nodes[f][-1]==joins[0] else wire[f][0][0]+'-']
    for i,w in enumerate(chain[1:-1]):
        a,b=joins[i],joins[i+1]
        if a==b:return held('SAME_ENTRY_EXIT_ON_VIA_WAY')
        ns=nodes[w];forward=(ns[0],ns[-1])==(a,b)
        if not forward and (ns[-1],ns[0])!=(a,b):return held('VIA_WAY_ENDPOINTS_NOT_BOUND')
        seq.extend((r[0]+'+' for r in wire[w]) if forward else (r[0]+'-' for r in reversed(wire[w])))
    seq.append(wire[t][0][0]+'+' if nodes[t][0]==joins[-1] else wire[t][-1][0]+'-')
    policy['rules'].append({'id':str(rid),'mode':'ONLY' if tags['restriction'].startswith('only_') else 'NO','ordered_edges':seq})
    policy['binding']['disposition']='BOUND_VIA_NODE' if is_node else 'BOUND_ORDERED_VIA_WAY';check_policy(policy)
    return policy

def compile_relation(geometry_path,relation_id):
    with closing(sqlite3.connect(Path(geometry_path).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF');db.execute('BEGIN');return compile_from_db(db,relation_id)

def audit(geometry_path):
    h=hashlib.sha256(); counts=collections.Counter(); matching=collections.Counter()
    with closing(sqlite3.connect(Path(geometry_path).resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('PRAGMA trusted_schema=OFF');db.execute('BEGIN'); m=dict(db.execute('SELECT k,v FROM meta'))
        for (i,) in db.execute('SELECT id FROM restrictions ORDER BY id'):
            policy=compile_from_db(db,i);ds=policy['binding']['disposition'];counts[ds]+=1
            h.update(hashlib.sha256(canonical(policy)).digest())
            for r in policy['rules']:
                req={'schema':'omega025/sequence/1','complete_history':True,'legs':[dict(edge=k,start=0,end=1000000) for k in r['ordered_edges']]}
                out=validate(policy,req)
                if out['status']=='NO_BLOCKER_IN_SCOPE' or out['road_permissions_granted']!=0:raise ValueError('false clearance')
                reasons={x['reason'] for x in out['reasons']}
                own='COMPLETED_PROHIBITED_ORDERED_CHAIN' in reasons
                if own != (r['mode']=='NO'):raise ValueError('source chain evaluated incorrectly')
                matching[ds+'_'+r['mode']]+=1
    return dict(schema='omega025/aggregate-rule-audit/1',profile=m['profile'],geometry_sha256=m['geometry_sha256'],source_sha256=m['source_sha256'],restriction_count=sum(counts.values()),classifications=dict(sorted(counts.items())),normalized_chain_checks=dict(sorted(matching.items())),policy_digest=h.hexdigest(),road_permissions_granted=0,native_route=False,real_routes_computed=0,scope='Individual relations only; no route finding; no complete policy coverage.')

def main():
    p=argparse.ArgumentParser(description=__doc__);s=p.add_subparsers(dest='command',required=True)
    b=s.add_parser('build');b.add_argument('geometry');b.add_argument('relation_id',type=int)
    a=s.add_parser('audit');a.add_argument('geometry')
    for sp in (b,a):sp.add_argument('--out')
    args=p.parse_args(); val=audit(args.geometry) if args.command=='audit' else compile_relation(args.geometry,args.relation_id);doc=json.dumps(val,ensure_ascii=False,sort_keys=True)+'\n'
    if args.out:
        with Path(args.out).open('x',encoding='utf8') as f:f.write(doc)
    else:print(doc,end='')
if __name__=='__main__':main()
