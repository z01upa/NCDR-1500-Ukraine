"""Counterfactual source topology only, not MP0 output, access or navigation."""
import csv,io,json,hashlib,sys
from collections import Counter
from pathlib import Path

def pin(path,sha):
    data=path.read_bytes()
    if hashlib.sha256(data).hexdigest()!=sha:raise ValueError(path.name)
    return data

def evaluate(edges,full):
    parent={}; degree=Counter()
    def root(n):
        while n!=parent[n]:
            parent[n]=parent[parent[n]]
            n=parent[n]
        return n
    for a,b in edges.values():
        for n in (a,b):
            parent.setdefault(n,n)
            degree[n]+=1
        parent[root(a)]=root(b)
    return dict(edges=len(edges),vertices=len(parent),components=len({root(n) for n in parent}),
        incomplete=sum(degree[n]!=full[n] for n in parent),
        artificial_ends=sum(degree[n]==1 and full[n]>1 for n in parent),
        missing_nodes=len(full)-len(parent),
        partial_complex_stars=sum(0<degree[n]<full[n] and full[n]>4 for n in parent))

def run(base,lab):
    mp0='947b2d1b1980a148ae22bebbc409b17eec6ec18dc5329720d171a8e58da2c3c2'
    pin(lab/'candidate.NON_DRIVABLE.mp0lab',mp0)
    ledger=json.loads(pin(lab/'migrated-ledger.private.json','7fec075f3cec1d035cf6341d3a801c9373d79d7538565d1b0e521398da926706'))
    if ledger['candidate_sha256']!=mp0:raise ValueError('binding')
    rows=ledger['physical_binding']['private_occurrence_rows']
    graph={(w,i):(a,b) for w,i,_,a,b,*_ in rows}
    raw=pin(base/'confluence/missing-segments/Kharkiv-CONFLUENCE-437.csv','35ebf603bf9b1e25fa0c0e5491676f0606a37280f10d6d66479d048cf5479c19')
    omitted={};complex_edges={}
    for r in csv.DictReader(io.StringIO(raw.decode('utf-8-sig'))):
        key=int(r['way_id']),int(r['segment_index_0'])
        pair=int(r['node_a']),int(r['node_b'])
        omitted[key]=pair
        if r['reason_code'].endswith('degree_above_4'):complex_edges[key]=pair
    overlap=graph.keys()&omitted.keys()
    if len(graph)!=len(rows) or len(overlap)!=167 or any(graph[k]!=omitted[k] for k in overlap) or graph.keys()&complex_edges.keys():raise ValueError('source identity')
    details=json.loads(pin(base/'resolution/transport-detail.private.json','5347108a262919800d1240b420a21e492a2762d2460bb7bb88acec9db260d58c'))
    via={n for r in details['relation_rows'] if r['status']=='PARTIAL_AT_VIA' for role,t,n in r['members'] if role=='via'}
    priority={k:p for k,p in complex_edges.items() if via.intersection(p)}
    full=Counter(n for p in (graph|omitted).values() if p[0]!=p[1] for n in p)
    nodes={n for p in graph.values() for n in p}
    closure=priority.copy()
    while True:
        hubs={n for p in closure.values() for n in p if full[n]>4}
        more={k:p for k,p in complex_edges.items() if k not in closure and hubs.intersection(p)}
        if not more:break
        closure.update(more)
    out={'base_mp0':mp0,'integrated':0,'status':'COUNTERFACTUAL_ONLY_NO_GO'}
    for mode,addition in [('baseline',{}),('via_only',priority),('completed_stars',closure),('complex',complex_edges)]:
        out[mode]=evaluate(graph|addition,full)
        out[mode]['existing_endpoint_histogram']=dict(Counter(sum(n in nodes for n in p) for p in addition.values()))
    return out

if __name__=='__main__': print(json.dumps(run(Path(sys.argv[1]),Path(sys.argv[2])),indent=2))
