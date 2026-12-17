"""Guard against losing frozen Kharkiv source occurrences in a detached union build."""
import json
from pathlib import Path
import sys

BASE='b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52'

def identities(rows):
    ids={(a,b,*sorted((c,d))) for a,b,c,d in rows}
    if len(ids)!=len(rows) or len({x[:2] for x in ids})!=len(ids):
        raise ValueError('ambiguous source way occurrence')
    return ids

def verify(old,new):
    if any(r.get('release')!='NO_GO' or r.get('drivable') is not False for r in (old,new)):
        raise ValueError('detached laboratory graph receipts required')
    a,b=(r['source'] for r in (old,new))
    if a['source_sha256']!=BASE:
        raise ValueError('wrong frozen source')
    old_ids,new_ids=(identities(r['retained_way_segment_node_ids']) for r in (a,b))
    lost=old_ids-new_ids
    if lost:
        raise ValueError(f'union lost {len(lost)} previous source occurrences')
    return dict(scope='DETACHED_GENERATED_GRAPH_NOT_TRANSPORT_RULES',prior_retained=len(old_ids),
                newly_retained=len(new_ids-old_ids),lost_retained=0,logical_edges=len(new_ids),
                old_omissions=len(a['excluded_segments']),new_omissions=len(b['excluded_segments']),
                release='NO_GO',mp0_sha256=new['artifact']['sha256'],source_sha256=b['source_sha256'])

if __name__=='__main__':
    print(json.dumps(verify(*(json.loads(Path(p).read_bytes()) for p in sys.argv[1:])),sort_keys=True,indent=2))
