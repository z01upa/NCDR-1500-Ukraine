"""Compile directed logical O25 policy into an overlapping-prefix history machine.
Never computes routes or permissions. Real source coverage must remain partial."""
import argparse, collections, hashlib, json, os, tempfile
from pathlib import Path

def enc(x): return (json.dumps(x,sort_keys=True,separators=(',',':'),ensure_ascii=False)+'\n').encode()
def pin(b): return hashlib.sha256(b).hexdigest()
def need(c,msg):
    if not c: raise ValueError(msg)
def compile_policy(p):
    need(p['schema']=='omega025/edge-policy/1' and type(p['coverage_complete']) is bool,'policy')
    topo={};states={}
    for e in p['edges']:
        k=e['key'];need(k not in topo and all(isinstance(s,str) and s for s in (k,e['source'],e['target'])),'edge identity')
        need(e['status'] in ('CONTROL','SOURCE_ONLY','UNKNOWN','DENY'),'edge status')
        topo[k]=[e['source'],e['target']];states[k]=e['status']
    # Sorted insertion gives stable node IDs on equivalent input permutations.
    rules=sorted(p['rules'],key=lambda r:r['id']); ids=set(); child=[{}];fail=[0];req=[set()];ban=[set()]
    for r in rules:
        seq=r['ordered_edges'];need(r['id'] not in ids and r['mode'] in ('NO','ONLY') and len(seq)>=2,'rule')
        ids.add(r['id']);need(all(k in topo for k in seq) and all(topo[x][1]==topo[y][0] for x,y in zip(seq,seq[1:])),'broken rule geometry')
        n=0
        for j,k in enumerate(seq):
            if j and r['mode']=='ONLY':req[n].add(k)
            if j==len(seq)-1 and r['mode']=='NO':ban[n].add(k)
            if k not in child[n]:
                child[n][k]=len(child);child.append({});fail.append(0);req.append(set());ban.append(set())
            n=child[n][k]
    q=collections.deque(child[0].values())
    while q:
        n=q.popleft();req[n].update(req[fail[n]]);ban[n].update(ban[fail[n]])
        for k,a in child[n].items():
            f=fail[n]
            while f and k not in child[f]:f=fail[f]
            fail[a]=child[f].get(k,0);q.append(a)
    holds=sorted({e for h in p['holds'] for e in h['edges']})
    need(all(k in topo for k in holds) and all(h['edges'] and h['reason'] for h in p['holds']),'holds')
    return topo,dict(schema='omega026/logical-machine/1',coverage=p['coverage_complete'],states=states,holds=holds,
        source_rules_sha256=pin(enc(rules)),source_holds_sha256=pin(enc(sorted(p['holds'],key=lambda h:enc(h)))),topology_sha256=pin(enc(topo)),
        nodes=[[child[i],fail[i],sorted(req[i]),sorted(ban[i])] for i in range(len(child))])
def evaluate(topo,m,q):
    need(pin(enc(topo))==m['topology_sha256'],'machine/topology mismatch')
    need(q['schema']=='omega025/sequence/1' and q['legs'] and type(q['complete_history']) is bool,'query')
    held=not(m['coverage'] and q['complete_history']);blocked=False;n=0;prev=None;end=None
    for i,leg in enumerate(q['legs']):
        k=leg['edge'];a=leg['start'];b=leg['end']
        need(type(a) is int and type(b) is int and 0<=a<b<=1000000,'interval')
        if k not in topo:held=True;n=0;prev=None;continue
        if i and (prev!=topo[k][0] or end!=1000000 or a!=0):held=True;n=0
        prev=topo[k][1];end=b;status=m['states'][k];held|=status=='UNKNOWN' or k in m['holds'];blocked|=status=='DENY'
        nodes=m['nodes'];_,_,req,ban=nodes[n]
        if len(req)>1 or set(req).intersection(ban):held=True
        elif (req and k not in req) or k in ban:blocked=True
        while n and k not in nodes[n][0]:n=nodes[n][1]
        n=nodes[n][0].get(k,0)
    return dict(status='BLOCKED' if blocked else 'HELD' if held else 'NO_BLOCKER_IN_SCOPE',native_route=False,road_permissions=0)
def persist(policy,out):
    topo,m=compile_policy(policy);d=Path(out);d.mkdir(exist_ok=True);parts={}
    for name,obj in [('typed_topology',topo),('logical_policy',m)]:
        raw=enc(obj);h=pin(raw);dest=d/h
        with tempfile.NamedTemporaryFile(dir=d) as f:
            f.write(raw);f.flush();os.fsync(f.fileno())
            try:os.link(f.name,dest);new=True
            except FileExistsError:new=False
        need(not dest.is_symlink() and pin(dest.read_bytes())==h,'corrupt stored component')
        parts[name]=dict(sha256=h,rebuilt=new)
    return parts
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('policy');p.add_argument('--sequence');p.add_argument('--store',required=True);a=p.parse_args()
    pol=json.loads(Path(a.policy).read_bytes());parts=persist(pol,a.store)
    if a.sequence:parts['query']=evaluate(*[json.loads((Path(a.store)/parts[n]['sha256']).read_bytes()) for n in ('typed_topology','logical_policy')],json.loads(Path(a.sequence).read_bytes()))
    print(json.dumps(parts,sort_keys=True))
