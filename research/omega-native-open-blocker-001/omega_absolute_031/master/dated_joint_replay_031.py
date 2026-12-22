"""Verify four actual integrated S5/S10 builds; S4 candidates are never emitted."""
import argparse,json
from pathlib import Path
from sparse_assembly_031 import verify
def run(geo,physical,new,held,metric,profile):
    results={}
    for edition in 'ab':
        values=[verify(geo,physical/f'{profile}-{edition}.NON_DRIVABLE.sqlite',new/f'{profile}-{edition}-{n}-031.NON_DRIVABLE.sqlite',metric,held/f'{profile}-{edition}.partial.jsonl') for n in (1,2)]
        a,b=values
        if a!=b or a['native'] or a['qualified_S4_heads'] or not a['counts']['S5'] or a['profile']!=profile:raise ValueError('unqualified repeated compilation')
        results[edition]=a
    a,b=results.values()
    if a['logical_claims_sha256']!=b['logical_claims_sha256'] or a['spans_sha256']==b['spans_sha256'] or a['extension_sha256']==b['extension_sha256']:raise ValueError('wrong pair of logical or physical editions')
    return {'scope':'full '+profile+' profile of masked S5/S10 fields; not a complete MP0; S4 candidates not physically emitted','new_physical_builds_per_layout_verified':2,'layouts':results,'native':False}
if __name__=='__main__':
    q=argparse.ArgumentParser();[q.add_argument(x,type=Path) for x in ('geo','physical','new','held','metric')];q.add_argument('profile');print(json.dumps(run(**vars(q.parse_args())),indent=2,sort_keys=True))
