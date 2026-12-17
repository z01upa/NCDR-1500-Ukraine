"""Deterministic half-open spatial grid for the detached OSM road model."""
import argparse, copy, hashlib, json
from collections import defaultdict
from pathlib import Path

def build(g, size):
    if size <= 0: raise ValueError('cell size must be positive')
    if set(g['restriction_relations']) != {r['id'] for r in g['restriction_records']}:
        raise ValueError('restriction provenance is incomplete')
    nodes = {}
    cells = defaultdict(lambda: dict(nodes=[], local_arcs=[], cut_ids=[], restriction_ids=[]))
    for n in sorted(g['nodes'], key=lambda x:x['id']):
        if n['id'] in nodes: raise ValueError('duplicate node identity')
        x,y=n['quantized_xy']
        if not all(type(t) is int for t in (x,y)): raise ValueError('noninteger coordinate')
        key=(x//size,y//size)
        nodes[n['id']] = key
        cells[key]['nodes'].append(n)
    ways=defaultdict(set)
    cuts=[]
    seen=set()
    for e in sorted(g['arcs'], key=lambda x:(x['segment'],x['from'],x['to'],x['direction'])):
        identity=(e['segment'],e['from'],e['to'],e['direction'])
        if identity in seen: raise ValueError('duplicate arc identity')
        seen.add(identity)
        a,b=(nodes[e[k]] for k in ('from','to'))
        ways[e['way']].update((a,b))
        if a==b:
            cells[a]['local_arcs'].append(e)
        else:
            i=len(cuts)
            cuts.append(dict(id=i,arc=e,from_cell=a,to_cell=b,native_encoding='UNKNOWN'))
            for c in (a,b):cells[c]['cut_ids'].append(i)
    restrictions=[]
    for r in sorted(g['restriction_records'], key=lambda x:x['id']):
        touched=set()
        unresolved=[]
        for m in r['members']:
            ref=int(m['ref'])
            if m['type']=='way' and ref in ways: touched.update(ways[ref])
            elif m['type']=='node' and ref in nodes: touched.add(nodes[ref])
            else: unresolved.append(m)
        for k in sorted(touched): cells[k]['restriction_ids'].append(r['id'])
        restrictions.append(dict(source=r,touched_cells=sorted(touched),members_without_retained_representation=unresolved,
                                 enforcement='NOT_IMPLEMENTED_BY_PARTITION'))
    result=dict(scope='DETACHED_GRAPH_PLAN_ONLY', cell_size_fixed_units=size, attribution=g['attribution'],
                original_osm_sha256=g['source_sha256'], cuts=cuts, restrictions=restrictions,
                source_exclusions=dict(ways=g['excluded_ways'],segments=g['excluded_segments']),
                parcels=[dict(key=k,bbox_half_open=[k[0]*size,k[1]*size,(k[0]+1)*size,(k[1]+1)*size],**v)
                           for k,v in sorted(cells.items())])
    verify(g,result)
    return result

def verify(g,p):
    nodes={n['id']:n for n in g['nodes']}
    seen={}
    arcs=[]
    attach=defaultdict(list)
    for c in p['parcels']:
        lo_x,lo_y,hi_x,hi_y=c['bbox_half_open']
        for n in c['nodes']:
            i=n['id'];x,y=n['quantized_xy']
            if i in seen or n!=nodes[i] or not(lo_x<=x<hi_x and lo_y<=y<hi_y):
                raise ValueError('invalid node partition')
            seen[i]=tuple(c['key'])
        for e in c['local_arcs']:
            if any(seen.get(e[k])!=tuple(c['key']) for k in ('from','to')):
                raise ValueError('misplaced local arc')
            arcs.append(e)
        for i in c['cut_ids']:attach[i].append(tuple(c['key']))
    for i,c in enumerate(p['cuts']):
        e=c['arc'];a,b=seen[e['from']],seen[e['to']]
        if i!=c['id'] or a==b or (tuple(c['from_cell']),tuple(c['to_cell']))!=(a,b) or sorted(attach[i])!=sorted((a,b)):
            raise ValueError('invalid cut')
        arcs.append(e)
    if set(attach)!=set(range(len(p['cuts']))): raise ValueError('dangling cut references')
    if set(seen)!=set(nodes) or sorted(map(canonical,arcs))!=sorted(map(canonical,g['arcs'])):
        raise ValueError('graph identity mismatch')
    if sorted(canonical(r['source']) for r in p['restrictions'])!=sorted(map(canonical,g['restriction_records'])):
        raise ValueError('restriction record loss')

def canonical(d): return json.dumps(d,sort_keys=True,ensure_ascii=False)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('source',type=Path)
    p.add_argument('output',type=Path)
    p.add_argument('--size',type=int,default=50)
    a=p.parse_args(); raw=a.source.read_bytes(); g=json.loads(raw)
    result=build(g,a.size)
    shuffled=copy.deepcopy(g)
    for k in ('nodes','arcs','restriction_records'):shuffled[k].reverse()
    assert canonical(build(shuffled,a.size))==canonical(result)
    for k in ('cuts','restrictions'):
        if not result[k]:continue
        broken=copy.deepcopy(result); broken[k].pop()
        try:verify(g,broken)
        except ValueError:pass
        else:raise AssertionError('loss undetected: '+k)
    result['input_model_sha256']=hashlib.sha256(raw).hexdigest()
    a.output.write_text(json.dumps(result,sort_keys=True,indent=2,ensure_ascii=False)+'\n')
    print(dict(nodes=len(g['nodes']),arcs=len(g['arcs']),parcels=len(result['parcels']),
               cuts=len(result['cuts']),restrictions=len(result['restrictions'])))
if __name__=='__main__':main()
