"""Count omission incidence by source keys, never by rounded coordinate."""
import csv,json,sys
from collections import Counter
from pathlib import Path
from hashlib import sha256
if not __debug__:raise RuntimeError('assertions required')
geo,mp,missing=(Path(x).read_bytes() for x in sys.argv[1:])
assert sha256(geo).hexdigest()=='be2bd1307df9413e154c5d3021f168ed50903332334d17eeeb1ee12b4133c3fc'
assert sha256(mp).hexdigest()=='782a76306b69be6e7553af6a4fe1e317e318b391be2fef2776eb5b35e34cd707'
assert sha256(missing).hexdigest()=='35ebf603bf9b1e25fa0c0e5491676f0606a37280f10d6d66479d048cf5479c19'
g,c=map(json.loads,(geo,mp))
rows=g['report']['source']['retained_way_segment_node_ids']+c['restored_source_incidence']
kept={(w,i):(a,b) for w,i,a,b,*_ in rows}
r=list(csv.DictReader(missing.decode('utf-8-sig').splitlines()))
omitted={(int(x['way_id']),int(x['segment_index_0'])):(int(x['node_a']),int(x['node_b'])) for x in r}
assert len(kept)==109444 and len(omitted)==437 and not kept.keys()&omitted.keys()
assert set(omitted)=={(w,i) for w,i,_ in g['report']['source']['excluded_segments']}-{(w,i) for w,i,*_ in c['restored_source_incidence']}
degree=Counter(n for x in (kept|omitted).values() for n in set(x))
high=[x for x in r if x['reason_code'].endswith('degree_above_4')]
nodes=set()
counts=Counter()
for x in high:
    ends=[int(x['node_a']),int(x['node_b'])]
    a,b=sorted(degree[n] for n in ends)
    assert b>4
    nodes.update(n for n in ends if degree[n]>4)
    counts[f'{a}:{b}']+=1
assert len(high)==242 and Counter(degree[n] for n in nodes)=={5:45,6:3}
print(json.dumps(dict(release='NO_GO',candidate_sha256=c['candidate_sha256'],
      high_degree_source_nodes=Counter(degree[n] for n in nodes),omitted_edges=len(high),
      endpoint_degree_pairs=counts),sort_keys=True,indent=2))
