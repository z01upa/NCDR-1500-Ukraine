"""Undirected source-identity audit; no motor access or native turn semantics."""
import argparse
from collections import Counter,defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import xml.etree.ElementTree as ET

def transitions(members,ways,retained, *, observe=None):
    groups={k:[(t,r) for t,r,z in members if z==k] for k in ('from','via','to')}
    f,v,t=(groups[k] for k in ('from','via','to'))
    if not(f and v and t):return 'missing_role',0,0
    if (len(members)!=sum(map(len,(f,v,t))) or any(k!='way' for k,_ in f+t) or len(f)!=1 or len(t)!=1):
        return 'unsupported_roles',0,0
    if len(v)==1 and v[0][0]=='node':
        chain=[f[0][1],t[0][1]]
        if any(w not in ways for w in chain):return 'missing_source_way',0,0
        joins=[{v[0][1]} & set(ways[chain[0]]) & set(ways[chain[1]])]
    elif all(k=='way' for k,_ in v):
        chain=[r for _,r in f+v+t]
        if any(w not in ways for w in chain):return 'missing_source_way',0,0
        joins=[set(ways[a]) & set(ways[b]) for a,b in zip(chain,chain[1:])]
    else:return 'unsupported_via_roles',0,0
    if not all(joins):return 'no_source_role_chain',0,0
    def legs(w,a,b,start,end):
        points=ways[w]
        left=[i for i,x in enumerate(points) if x==a]
        right=[i for i,x in enumerate(points) if x==b]
        if start:return [((w,k),) for i in right for k in (i-1,i) if 0<=k<len(points)-1]
        if end:return [((w,k),) for i in left for k in (i-1,i) if 0<=k<len(points)-1]
        return [tuple((w,k) for k in range(min(i,j),max(i,j)))
                for i in left for j in right if i!=j and a!=b]
    source=set()
    attempts=0
    for keys in product(*joins):
        options=[legs(w,keys[k-1] if k else None,keys[k] if k<len(keys) else None,k==0,k==len(keys))
                 for k,w in enumerate(chain)]
        attempts+=1
        for steps in product(*options):
            attempts+=1
            if attempts>100000:return 'unresolved_enumeration_bound',0,0
            route=sum(steps,())
            if len(route)==len(set(route)) or chain[0]==chain[-1]:source.add((keys,route))
        if attempts>100000:return 'unresolved_enumeration_bound',0,0
    if not source:return 'no_source_role_chain',0,0
    kept={r for r in source if all(i in retained.get(w,()) for w,i in r[1])}
    if observe is not None:
        observe(frozenset(source),frozenset(kept))
    state=('zero_retained_chains' if not kept else
           'one_retained_chain' if len(kept)==1 else 'multiple_retained_chains')
    return state,len(source),len(kept)


def audit(source,mp0,receipt):
    if (sha256(source).hexdigest()!=receipt['source']['source_sha256']
        or sha256(mp0).hexdigest()!=receipt['artifact']['sha256']
        or receipt['drivable'] is not False):
        raise ValueError('revision mismatch')
    root=ET.fromstring(source)
    ways={int(w.attrib['id']):[int(n.attrib['ref']) for n in w.findall('nd')] for w in root.findall('way')}
    if len(ways)!=len(root.findall('way')):raise ValueError('duplicate source way')
    retained=defaultdict(set)
    for w,i,a,b in receipt['source']['retained_way_segment_node_ids']:
        if i<0 or i in retained[w] or ways[w][i:i+2] not in ([a,b],[b,a]):
            raise ValueError('bad retained road occurrence')
        retained[w].add(i)
    stats=Counter()
    for r in root.findall('relation'):
        tags={t.attrib['k']:t.attrib['v'] for t in r.findall('tag')}
        if tags.get('type','').startswith('restriction') or any(k.split(':')[0]=='restriction' for k in tags):
            m=[(a.attrib['type'],int(a.attrib['ref']),a.attrib['role']) for a in r.findall('member')]
            stats[transitions(m,ways,retained)[0]]+=1
    return dict(scope='undirected_source_identity_only',counts=stats,total=sum(stats.values()),
                missing_roles_may_be_clipped_source=True,native_serialized=False,release='NO_GO')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('source',type=Path);p.add_argument('mp0',type=Path);p.add_argument('receipt',type=Path)
    a=p.parse_args()
    print(json.dumps(audit(a.source.read_bytes(),a.mp0.read_bytes(),json.loads(a.receipt.read_bytes())),indent=2,sort_keys=True))
