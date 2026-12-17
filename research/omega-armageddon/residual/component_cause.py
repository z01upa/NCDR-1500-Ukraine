"""Audit lost connections by source-node identity; publish aggregates only."""
from collections import Counter
from hashlib import file_digest
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'coincident'))
from graph_delta import extract, receipt
from collections import defaultdict
from decimal import Decimal

def analyze(retained, omitted):
    if retained.keys() & omitted.keys(): raise ValueError('overlapping occurrences')
    def connected(rows):
        parents={}; degrees=Counter()
        def root(x):
            while parents[x]!=x:
                parents[x]=parents[parents[x]]; x=parents[x]
            return x
        for u,v in rows.values():
            degrees.update((u,v))
            parents.setdefault(u,u); parents.setdefault(v,v)
            parents[root(u)]=root(v)
        return {n:root(n) for n in parents},degrees
    live,ld=connected(retained)
    full,fd=connected(retained|omitted)
    touching=Counter(n for uv in omitted.values() for n in uv)
    lost=set(full)-set(live)
    splits=defaultdict(set)
    for n,k in live.items(): splits[full[n]].add(k)
    # Compare full components with those represented by candidate nodes. A
    # missing-only component never contributes candidate component pieces.
    histogram=Counter(len(splits[k]) for k in set(full.values()))
    artificial={n for n,d in ld.items() if d==1 and fd[n]>1}
    real={n for n,d in ld.items() if d==1 and fd[n]==1}
    if any(fd[n]!=1+touching[n] or touching[n]==0 for n in artificial):
        raise ValueError('unexplained degree discrepancy')
    return dict(candidate_components=len(set(live.values())), source_components=sum(histogram.values()),
                source_component_piece_histogram=dict(histogram),
                missing_source_nodes=len(lost), artificial_dead_ends=len(artificial),
                actual_source_dead_ends=len(real), all_source_dead_ends=sum(d==1 for d in fd.values()),
                omitted_incidence_per_artificial_end=dict(Counter(touching[n] for n in artificial)),
                omitted_edge_count_by_artificial_endpoints=dict(Counter(sum(n in artificial for n in uv) for uv in omitted.values())),
                omitted_edges_between_live_components=sum(u in live and v in live and live[u]!=live[v] for u,v in omitted.values()),
                omitted_edges_internal_to_live_component=sum(u in live and v in live and live[u]==live[v] for u,v in omitted.values()),
                omitted_edges_touching_missing_vertex=sum(u not in live or v not in live for u,v in omitted.values()))

def run(source, original, candidate):
    pin,old=receipt(original)
    pin2,current=receipt(candidate)
    with source.open('rb') as f:
        if file_digest(f,'sha256').hexdigest()!=pin or pin2!=pin:
            raise ValueError('source mismatch')
    def omissions(folder):
        return {(w,i):r for w,i,r in json.loads((folder/'LAB_REVISION.json').read_text())['source']['excluded_segments']}
    initial=omissions(original); remain=omissions(candidate)
    refs,xy=extract(source,initial.keys())
    if set(current)|remain.keys() != set(old)|initial.keys() or any(r!='zero_quantized_length' for r in remain.values()):
        raise ValueError('candidate scope mismatch')
    if any(old[k]!=current.get(k) for k in old): raise ValueError('prior occurrence changed')
    for k,ab in refs.items():
        if k in current and current[k] not in (ab,ab[::-1]):raise ValueError('restored endpoints differ')
    for k in remain:
        a,b=refs[k]
        q=lambda n:tuple(round(Decimal(s)*100000) for s in xy[n])
        if a==b or q(a)!=q(b):raise ValueError('remaining omission not distinct source nodes sharing one XY')
    remain_rows={k:refs[k] for k in remain}
    exact_zero={k for k,(a,b) in remain_rows.items() if tuple(map(Decimal,xy[a]))==tuple(map(Decimal,xy[b]))}
    positive={k:ab for k,ab in remain_rows.items() if k not in exact_zero}
    result=analyze(current,remain_rows)
    result['positive_only_counterfactual_not_encoded']=analyze(
            current|positive,{k:remain_rows[k] for k in exact_zero})
    result['exact_zero_edge_alone_counterfactual_not_encoded']=analyze(
            current|{k:remain_rows[k] for k in exact_zero},positive)
    return result

if __name__=='__main__':
    print(json.dumps(run(*map(Path,sys.argv[1:])),indent=2))
