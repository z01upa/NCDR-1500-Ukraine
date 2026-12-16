"""Combine nine aggregate stock receipts, refusing partial or mismatched runs."""
from pathlib import Path
import json
from collections import Counter
IDS=(7178,7182,7183,7184,7185,7186,7187,7188,7190)
def summarize(path):
    totals=Counter(); rows={}
    for i in IDS:
        p=path/f"{'Extra_' if i in (7178,7182,7183,7190) else 'CD_'}{i}.json"
        raw=json.loads(p.read_bytes())
        k=f'CD_{i}'
        if set(raw)!={k}:raise ValueError('unexpected disc')
        d=raw[k]
        c=d['counts'];totals.update(c)
        rows[k]=dict(sha256=d['mp0_sha256'],rows=c['total'],blocks=d['parcels'],s8_blocks=c['s8_nonempty_parcels'],RD=d['rd_count'],IOF=d['iof_count'],role=('UPDATE_EUROPA' if i==7190 else 'REGIONAL_MAP'))
    if len({d['sha256'] for d in rows.values()})!=len(rows):raise ValueError('duplicate MP0 revision')
    return dict(scope='STRUCTURAL_NOT_NATIVE_ADDRESS_LOOKUP', discs=rows, totals=dict(totals), release='NO_GO')
if __name__=='__main__':
 import sys
 print(json.dumps(summarize(Path(sys.argv[1])),indent=2))
