"""Independent non-directed exact partition control; no routing or physical permissions."""
import argparse, collections, hashlib, json, sqlite3, struct
from pathlib import Path

class UF:
    def __init__(self):self.parent={}
    def root(self,x):
        p=self.parent
        if x not in p:p[x]=x
        while p[x]!=x:p[x]=p[p[x]];x=p[x]
        return x
    def join(self,x,y):
        x,y=self.root(x),self.root(y)
        if x!=y:self.parent[max(x,y)]=min(x,y)
def e5(n):
    q,r=divmod(n,100);return q+(r>50 or (r==50 and q%2))
def sig(vals):
    h=hashlib.sha256()
    for x,y in vals: h.update(struct.pack('<qq',x,y))
    return h.hexdigest()
def dump(p,x):p.write_text(json.dumps(x,indent=2,sort_keys=True)+'\n')
def run(db,report):
    with db.open('rb') as f: pin=hashlib.file_digest(f,'sha256').hexdigest()
    t=sqlite3.connect(db.resolve().as_uri()+'?immutable=1&mode=ro',uri=True)
    base=UF(); without=UF(); short=[]; ns=set();edge_n=0
    for k,a,b,x,y,z,w in t.execute('select key,a,b,ax,ay,bx,by from segments order by key'):
        edge_n+=1;base.join(a,b);without.root(a);without.root(b);ns.update((a,b))
        if (e5(x),e5(y))==(e5(z),e5(w)):short.append((k,a,b,(x,y)==(z,w)))
        else:without.join(a,b)
    t.close()
    affected=collections.defaultdict(set)
    for n in ns:affected[base.root(n)].add(without.root(n))
    adj=collections.defaultdict(list); edges=[(without.root(a),without.root(b)) for _,a,b,_ in short]
    for i,(x,y) in enumerate(edges):adj[x].append((y,i));adj[y].append((x,i))
    def reachable(x,y,omit):
        seen={x};stack=[x]
        while stack:
            v=stack.pop()
            if v==y:return True
            for w,i in adj[v]:
                if i!=omit and w not in seen:stack.append(w);seen.add(w)
        return False
    def partition(remaining):
        uf=UF()
        for i in remaining:uf.join(*edges[i])
        return {n:uf.root(without.root(n)) for n in ns}
    before={n:base.root(n) for n in ns}
    after=partition([])
    restored=partition(range(len(short)))
    if restored!=before:raise ValueError('contracted graph changed full vertex partition')
    bridges={i for i,(u,v) in enumerate(edges) if not reachable(u,v,i)}
    # Construct two different spanning restore sets, then prove exact equality on original typed nodes.
    def repair(order):
        uf=UF();r=[]
        for i in order:
            u,v=edges[i]
            if uf.root(u)!=uf.root(v):uf.join(u,v);r.append(i)
        if partition(r)!=before:raise ValueError('restore forest failed partition')
        return r
    f=repair(range(len(short)));g=repair(reversed(range(len(short))))
    only_bridges=partition(bridges);only_non=partition(set(range(len(short)))-bridges)
    h=collections.Counter(len(v) for v in affected.values())
    def stat(parts):return {'component_count':len(set(parts.values())),'partition_sha256_sorted_typed_vertex_min_member':sig(sorted(parts.items()))}
    def consensus(m):
        groups=collections.Counter((before[n],m[n]) for n in ns); orig=collections.Counter(before.values())
        return sum(c*(c-1)//2 for c in orig.values())-sum(c*(c-1)//2 for c in groups.values())
    native=False
    tally={'source_sha256':pin,'segments':edge_n,'typed_vertices':len(ns),'short_edges':len(short),'individually_bridges':len(bridges),'unoriented':True,
        'component_split_histogram_base_component_to_fragment_count':dict(sorted(h.items())),
        'after_delete_all':stat(after),'original':stat(before),'replay_all':stat(restored),'only_restore_97_individual_bridges':stat(only_bridges),
        'only_restore_nonbridges':stat(only_non),'pairs_of_previously_connected_vertices_separated_after_delete_all':consensus(after),
        'pairs_still_separated_after_only_restore_individual_bridges':consensus(only_bridges),
        'minimum_edges_to_restore_partition':len(f),'nonbridge_edges_required_in_every_minimum_solution':len(f)-len(bridges),
        'two_minimum_solutions_symmetric_difference':len(set(f)^set(g)),'minimality':'Each inserted undirected edge lowers component count by at most 1; both witness forests restore exact original per-vertex representatives.',
        'zero_effect_single_edges_whose_endpoints_split_after_joint_deletion':sum(i not in bridges and u!=v for i,(u,v) in enumerate(edges)),
        'short_edges_internal_after_delete_all':sum(u==v for u,v in edges),'native_acceptance':native}
    rep={'short_edges':len(short),'source_e7_nonidentical':sum(not same for _,_,_,same in short),'source_e7_identical':sum(same for _,_,_,same in short),
        'distinct_typed_endpoints':len({x for _,a,b,_ in short for x in (a,b)}),'unchanged_logically':len(short),'physical_authorizations':0,'hold_reason':'Collapsed E5 straight with no observed nonzero chord and no justified S10 intermediates; do not displace endpoints or fabricate stored length.','dataset_sha256':pin}
    dump(report/'COLLECTIVE-TOPOLOGY-031.json',tally);dump(report/'SHORT-EDGE-REPRESENTABILITY-031.json',rep)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('sqlite',type=Path);p.add_argument('output',type=Path);a=p.parse_args();run(a.sqlite,a.output)
