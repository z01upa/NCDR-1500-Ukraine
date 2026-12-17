"""Research-only partition planning for ncdr224-osm-readonly-v1 graphs.

Imports the confirmed S0 encoder and preservation verifier from the existing
toolchain. This does not encode S2, assign native indices, or certify a map.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path

from ncdr_mac.parcel_plan import canonical, verify
from tools.NCDR224_NATIVE_PARCEL_WRITER import new_s0

MAX_RAW = 65535
MAX_EDGES = 4096
MAX_PARCELS = 256


def _graph(g, *, lab_coincident_s0=False):
    if g['schema'] != 'ncdr224-osm-readonly-v1':
        raise ValueError('unsupported detached graph schema')
    if len(g['restriction_records']) != len({r['id'] for r in g['restriction_records']}) or set(g['restriction_relations']) != {r['id'] for r in g['restriction_records']}:
        raise ValueError('incomplete or duplicate restriction provenance')
    nodes = {n['id']: n for n in g['nodes']}
    if not nodes or len(nodes) != len(g['nodes']):
        raise ValueError('empty graph or duplicate node identity')
    coords = {i: tuple(n['quantized_xy']) for i, n in nodes.items()}
    if any(len(p) != 2 or any(type(x) is not int for x in p) or not (-18000000 <= p[0] <= 18000000 and -9000000 <= p[1] <= 9000000) for p in coords.values()):
        raise ValueError('invalid fixed-point coordinates')
    if not lab_coincident_s0 and len(set(coords.values())) != len(coords):
        raise ValueError('coordinate collision; no proven topology rule')
    arcs = sorted(g['arcs'], key=lambda a: (a['segment'], a['from'], a['to'], a['direction']))
    pair_by_segment = {}
    incidence = defaultdict(set)
    seen = set()
    for a in arcs:
        u,v = a['from'],a['to']
        sid = a['segment']
        ident = (sid,u,v,a['direction'])
        if u == v or u not in nodes or v not in nodes or ident in seen:
            raise ValueError('invalid or duplicate directed arc')
        seen.add(ident)
        pair = tuple(sorted((u,v)))
        if pair_by_segment.setdefault(sid,pair) != pair:
            raise ValueError('segment endpoints disagree')
        incidence[u].add(sid)
        incidence[v].add(sid)
    return nodes,coords,arcs,pair_by_segment,incidence


def plan(g, strategy='min-cut', max_raw=MAX_RAW, grid_size=50, *, lab_long_s4=False, lab_coincident_s0=False):
    if strategy not in ('min-cut','median','grid'):
        raise ValueError('unsupported strategy')
    if not 1 <= max_raw <= MAX_RAW or grid_size < 1:
        raise ValueError('invalid research budget')
    nodes,coords,arcs,pairs,inc = _graph(g,lab_coincident_s0=lab_coincident_s0)

    counts = Counter(coords.values())
    pinned_edges = [pair for pair in pairs.values()
                    if any(counts[coords[n]]>1 for n in pair)] if lab_coincident_s0 else []
    if pinned_edges and strategy=='grid':
        raise ValueError("grid has no coincident-group isolation rule")

    def footprint(ids):
        # Reserve an S5-sized slot for each incident segment, including cuts.
        # S2 and unknown section bytes are deliberately NOT estimated.
        e = len(set().union(*(inc[i] for i in ids)))
        continuations = sum(len(inc[i]) >= 5 for i in ids) if lab_long_s4 else 0
        n = len(ids) + continuations
        # Continuation repeats its preceding S0 point and therefore adds
        # one four-byte zero delta, without introducing a separate run.
        points = sorted({coords[i] for i in ids})
        repeat_deltas = len(ids)-len(points)
        raw = (46 + len(new_s0(points)) +
               4*(continuations+repeat_deltas) + 10*n + 14*e) if n <= MAX_RAW else MAX_RAW+1
        return raw,e

    if strategy == 'grid':
        grid = defaultdict(list)
        for i,(x,y) in coords.items():
            grid[(x//grid_size,y//grid_size)].append(i)
        groups = [sorted(v) for _,v in sorted(grid.items())]
        if any(raw>max_raw or e>MAX_EDGES for raw,e in map(footprint,groups)):
            raise ValueError('fixed grid exceeds projected local budget')
    else:
        groups = []
        pending = [sorted(nodes)]
        while pending:
            ids = pending.pop()
            raw,e = footprint(ids)
            if raw <= max_raw and e <= MAX_EDGES:
                groups.append(ids)
                continue
            best = None
            for axis in (0,1):
                ordered = sorted(ids,key=lambda i:(coords[i][axis],coords[i][1-axis],i))
                rank = {i: k for k,i in enumerate(ordered)}
                # Count crossing physical segments, not their directed copies.
                changes = [0]*(len(ids)+1)
                for u,v in pairs.values():
                    if u in rank and v in rank:
                        a,b = sorted((rank[u],rank[v]))
                        changes[a+1] += 1
                        changes[b+1] -= 1
                blocked = [0]*(len(ids)+1)
                for u,v in pinned_edges:
                    if u in rank and v in rank:
                        a,b=sorted((rank[u],rank[v]))
                        blocked[a+1]+=1
                        blocked[b+1]-=1
                cuts = forbidden = 0
                for k in range(1,len(ids)):
                    cuts += changes[k]
                    forbidden += blocked[k]
                    if forbidden:
                        continue
                    if coords[ordered[k-1]][axis] == coords[ordered[k]][axis]:
                        continue
                    # Bound skew so the project does not create singleton
                    # parcels merely because they have a zero-cut separator.
                    skew = abs(len(ids)-2*k)
                    imbalanced = len(ids)>=8 and skew>len(ids)//2
                    score = (imbalanced,cuts,skew,axis,k) if strategy == 'min-cut' else (skew,axis,k)
                    if best is None or score<best[0]:
                        best = (score,ordered,k)
            if best is None:
                raise ValueError('no supported spatial split under projected budget')
            _,ordered,k = best
            pending.extend((ordered[k:],ordered[:k]))
            if len(pending)+len(groups)>MAX_PARCELS:
                raise ValueError('existing lab container profile permits at most 256 parcels')

    if len(groups)>MAX_PARCELS:
        raise ValueError('existing lab container profile permits at most 256 parcels')
    groups.sort(key=lambda ids: min(coords[i] for i in ids))
    owner = {}
    parcels = []
    for key, ids in enumerate(groups):
        xs,ys = zip(*(coords[i] for i in ids))
        raw,e = footprint(ids)
        record = dict(key=[key], bbox_half_open=[min(xs),min(ys),max(xs)+1,max(ys)+1],
                      nodes=[nodes[i] for i in sorted(ids)], local_arcs=[], cut_ids=[], restriction_ids=[],
                      projected_s0_s4_s5_bytes=raw, incident_segment_budget=e)
        parcels.append(record)
        owner.update((i,key) for i in ids)

    ways = defaultdict(set)
    cuts = []
    for a in arcs:
        first,last = owner[a['from']],owner[a['to']]
        ways[a['way']].update((first,last))
        if first==last:
            parcels[first]['local_arcs'].append(a)
        else:
            ident = len(cuts)
            cuts.append(dict(id=ident,arc=a,from_cell=[first],to_cell=[last],native_encoding='UNKNOWN'))
            for c in (first,last):
                parcels[c]['cut_ids'].append(ident)
    restrictions = []
    for r in sorted(g['restriction_records'],key=lambda r:r['id']):
        touched = set()
        unresolved = []
        for m in r['members']:
            kind, ref = m['type'],int(m['ref'])
            if kind=='way' and ref in ways:
                touched.update(ways[ref])
            elif kind=='node' and ref in owner:
                touched.add(owner[ref])
            else:
                unresolved.append(m)
        for k in sorted(touched):
            parcels[k]['restriction_ids'].append(r['id'])
        restrictions.append(dict(source=r,touched_cells=[[k] for k in sorted(touched)],
              members_without_retained_representation=unresolved,enforcement='NOT_IMPLEMENTED_BY_PARTITION'))
    degree = Counter(len(inc[i]) for i in nodes)
    pair_counts = Counter(pairs.values())
    result = dict(scope='DETACHED_GRAPH_PLAN_ONLY',strategy=strategy,
          raw_projection_cap=max_raw, raw_projection_excludes=['S2','ancillary sections','compressed extent','runtime memory'] + ([] if lab_long_s4 else ['continuations']),
          native_limits=dict(local_s5_keys=MAX_EDGES,native_unpacked_extent=MAX_RAW, existing_lab_parcel_count=MAX_PARCELS),
          attribution=g['attribution'],original_osm_sha256=g['source_sha256'],
          source_exclusions={k:sorted(g['excluded_'+k],key=canonical) for k in ('ways','segments')},
          parcels=parcels,cuts=cuts,restrictions=restrictions,
          blockers=dict(interparcel_encoding=bool(cuts),access=any(a['access_status']=='UNKNOWN_ACCESS' for a in arcs),
              restriction_encoding=bool(restrictions),s4_profile_unsupported_degree=sum(v for k,v in degree.items() if not 1<=k<=(7 if lab_long_s4 else 4)),
              s5_profile_parallel_pairs=sum(v>1 for v in pair_counts.values())))
    verify(g,result)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('source',type=Path); p.add_argument('output',type=Path)
    p.add_argument('--strategy',choices=('min-cut','median','grid'),default='min-cut')
    p.add_argument('--max-raw',type=int,default=MAX_RAW)
    p.add_argument('--grid-size',type=int,default=50)
    args = p.parse_args()
    raw = args.source.read_bytes()
    result = plan(json.loads(raw),args.strategy,args.max_raw,args.grid_size)
    result['input_model_sha256'] = sha256(raw).hexdigest()
    with args.output.open('x') as out:
        out.write(json.dumps(result,ensure_ascii=False,sort_keys=True,indent=2)+'\n')


if __name__=='__main__':
    main()
