"""Read-only audit of IL node witnesses within internal S5 graph neighborhoods."""
from collections import Counter,defaultdict
import json,struct as s,sys,hashlib
from pathlib import Path
from join import endpoints,lists
from il_heads import logical,parts,inflate

def graph(d):
    start,n=s.unpack_from('<HH',d,20);adj=defaultdict(set)
    for i in range(n):
        off=start+14*i
        f=s.unpack_from('<H',d,off)[0]
        if not f&0x3000:
            a,b=s.unpack_from('<HH',d,off+6)
            if a!=b:adj[a].add(b);adj[b].add(a)
    return adj

def audit(adj,labels,controls):
    c=Counter()
    for a,b,k in controls:
        for scope,center in [('true',k),('shifted',k+1)]:
            here=labels.get(center,set())
            nodes=adj.get(center,set())
            one=here.union(*(labels.get(v,set()) for v in nodes))
            two=one.union(*(labels.get(w,set()) for v in nodes for w in adj[v]))
            c.update({scope+'_local':a in here and b in here,
                      scope+'_one_hop':a in one and b in one,
                      scope+'_two_hops':a in two and b in two,
                      scope+'_one_hop_new_owner':a in one and a not in here,
                      scope+'_one_hop_new_target':b in one and b not in here})
        c['rows']+=1
    return c

def run(dp):
    mp,rd,iof,il=[next(dp.glob('*.'+r)) for r in ('MP0','RD','IOF','IL')]
    rdb=rd.read_bytes()
    n=s.unpack_from('<I',rdb,86)[0]
    if len(rdb)!=94+60*n:raise ValueError('RD extent')
    controls=defaultdict(list)
    for a,b,k in lists(logical(iof),logical(il),n):
        p,i=divmod(k,4096);controls[p].append((a,b,i))
    _,r,_,z=parts(mp.read_bytes())
    if max(controls,default=-1)>=len(r):raise ValueError('parcel')
    out=Counter()
    for p,q in controls.items():
        d=inflate(z[p],r[p][5])
        h,lab=endpoints(d,n,Counter())
        if any(i>=len(h) or not h[i] for _,_,i in q):raise ValueError('IL head')
        adj=graph(d)
        if any(i>=len(h) or not h[i] for i in adj):raise ValueError('S5 endpoint head')
        out.update(audit(adj,lab,q))
    return dict(region=mp.stem,sha256={p.suffix:hashlib.sha256(p.read_bytes()).hexdigest() for p in (mp,rd,iof,il)},counts=dict(out),scope='UNDIRECTED_INTERNAL_GRAPH_NEGATIVE_CONTROL_NOT_NATIVE_SELECTION')
if __name__=='__main__':print(json.dumps([run(Path(p)) for p in sys.argv[1:]],indent=2))
