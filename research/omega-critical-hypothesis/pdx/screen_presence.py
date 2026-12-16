"""Reject simple PDX library spatial-membership hypotheses using flags only."""
import json
from pathlib import Path
import library_parity as lp

FIELDS = ('tail_a','tail_b','tail_c','x','y','phone','address','number_candidate')

def summaries(primary,secondary):
    if secondary-primary:
        raise ValueError('multiset not nested')
    results={}
    for state,rows in [('included',secondary),('omitted',primary-secondary)]:
        counts=lp.Counter()
        for blob,n in rows.items():
            entry,end=lp.row(blob,0,len(blob))
            if end!=len(blob):
                raise ValueError('row extent')
            for f in FIELDS:
                counts[f]+=n*bool(getattr(entry,f))
        results[state]=dict(rows=sum(rows.values()),nonzero=dict(counts))
    return results

if __name__=='__main__':
    import sys
    lp.parity=summaries
    print(json.dumps({p.name:lp.audit(p) for p in map(Path,sys.argv[1:])},indent=2))
