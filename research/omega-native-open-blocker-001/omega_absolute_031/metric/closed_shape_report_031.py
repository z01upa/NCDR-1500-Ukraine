"""Aggregate observed, coincident endpoint original S5. No coordinates or per-record indices."""
import json
from pathlib import Path
def run(base,closed,out):
    root=base/'research/omega-native-open-blocker-001'
    profiles={}
    for p in sorted(closed.glob('*.pin')):
        label=p.stem;counts={k:int(v) for k,v in (l.split() for l in (closed/(label+'.counts')).read_text().splitlines())}
        if label.startswith('CD_'):
            old=json.loads((root/'map_factory_001'/('original_'+label.lower()+'.json')).read_text())
            if counts.get('coincident_endpoint_rows',0)-counts.get('nonpositive_word',0)!=old['counts']['S5_equal_XY_positive_length']:raise ValueError('original census disagreement')
        profiles[label]={'physical_member_pin':p.read_text().strip(),'counts':counts}
    cds=[v['counts'] for k,v in profiles.items() if k.startswith('CD_')]
    fields=['coincident_endpoint_rows','straight_no_interiors','s10_flag','no_coordinate_leaves_endpoint','same_local_physical_slot','external_endpoint','nonpositive_word']
    totals={k:sum(q.get(k,0) for q in cds) for k in fields}
    doc={'verified_ordinary_members':profiles,'eight_original_disc_family_partial_if_missing':totals,'independent_volumes':len(cds),
        'interpretation':'Existing S10 interiors of a loop returning to the start are not a precedent for inventing intermediate vertices on dated straight segments. Copies count physically, not as independent geographic roads. No native gate or new road permissions.'}
    (out/'ORIGINAL-COINCIDENT-S5-CONTROL-031.json').write_text(json.dumps(doc,indent=2,sort_keys=True)+'\n')
if __name__=='__main__':
    import sys
    run(*(Path(x) for x in sys.argv[1:]))
