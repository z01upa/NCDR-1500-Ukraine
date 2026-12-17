"""Generate and verify a road FEA micro-cohort from an independently read city MP0."""
import argparse, json, sys
from collections import defaultdict
from hashlib import sha256
from pathlib import Path

def run(root, mp0, receipt):
    sys.path[:0]=[str(root/'factory'),str(root/'fea')]
    from tools.ncdr231_link.NCDR231_LINK_VERIFY import verify
    from factory import compile_data, source_plan,verify_plan
    from revision_guard import compare
    report=json.loads(receipt)
    pin=sha256(mp0).hexdigest()
    if pin!='baf288f76fb7bdcd5da2cd74ac018c1786261e8414c75b3e00301d7a04e2e688' or report.get('source',{}).get('source_sha256')!='b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52':
        raise ValueError('not the pinned held-out city cohort revision')
    if report['artifact']['sha256']!=pin or report['profile']!='LAB_COINCIDENT_KEYS_GEOMETRY_ONLY':
        raise ValueError('input revision does not match the city receipt')
    census=verify(mp0,lab_coincident_s0=True,lab_long_s4=True)
    nodes=dict(census['logical_keyed_nodes'])
    groups=defaultdict(list)
    for u,v in census['logical_keyed_edges']:
        if u[0]==v[0] and 0<max(abs(a-b) for a,b in zip(nodes[u],nodes[v]))<=512:
            groups[tuple(sorted((nodes[u],nodes[v])))].append((u,v))
    repeated=sorted(k for k,edges in groups.items() if len(edges)>1)
    if not repeated:
        raise ValueError('no discriminating city cohort')
    shapes=repeated[:8]
    edges=sorted(e for k in shapes for e in groups[k])
    coords=[nodes[k] for e in edges for k in e]
    xs,ys=zip(*coords)
    plan=dict(type='FeatureCollection',grid=[min(xs),min(ys),max(xs)-min(xs)+1,max(ys)-min(ys)+1,1,1],
              scales=[[1,2,3,4],[5,6,7],[8,9],[10,11,12,13]],mp0_sha256=pin,features=[])
    for i,(u,v) in enumerate(edges):
        plan['features'].append(dict(type='Feature',id=i,geometry=dict(type='LineString',coordinates=[nodes[u],nodes[v]]),
             properties=dict(road_heads=[u,v],kind=20,anchor=nodes[u],label='',masks=[1,None,None,None])))
    # The independent census remains the authority for subset membership;
    # the guard compares projected exact cohort edges, never trusts geometry.
    cohort=dict(census,logical_keyed_edges=edges)
    normalize=lambda x:json.loads(json.dumps(x))
    guard=compare(normalize(plan),normalize(cohort),mp0)
    raw,counts=compile_data(plan)
    if verify_plan(raw,source_plan(plan))!=[len(edges),0,0,0] or counts!=[len(edges),0,0,0]:
        raise ValueError('FEA physical record count mismatch')
    return dict(guard,records=counts,fea_bytes=len(raw),fea_sha256=sha256(raw).hexdigest(),
                source_sha256=report['source']['source_sha256'],scope='LAB_ONLY_CITY_COHORT')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('root','mp0','receipt'):
        p.add_argument(name,type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.root,a.mp0.read_bytes(),a.receipt.read_bytes()),sort_keys=True))
