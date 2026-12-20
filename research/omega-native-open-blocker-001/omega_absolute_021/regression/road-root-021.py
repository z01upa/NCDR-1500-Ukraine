"""Independent twice-seeded exact held MP0 reopening across two topologies."""
from hashlib import sha256
from pathlib import Path
import argparse
import json
import sys

def run(base):
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'road'))
    from scale_021 import build,read
    rows=[]
    for n in (12,32,64,96):
        for v in ('terrace','switchback'):
            items=[]
            for d in ('A','B'):
                b,m,g=build(base,n,d,v)
                q=read(base,b,m)
                assert q['edition_sha256']==g['edition_sha256']
                assert len(q['catalogue'])==n and len(q['addresses'])==2
                items.append((b,q))
            a,b=[x[1] for x in items]
            assert a['metrics']==b['metrics'] and a['source_coverage']==b['source_coverage']
            assert a['edition_sha256']!=b['edition_sha256']
            rows.append(dict(parcels=n,variant=v,physical_s5=len(a['owners']),
                seams=len(a['peers'])//2,source_holds=[q['record_id'] for q in a['source_coverage']
                if not q['status'].endswith('-projected')],
                A=sha256(items[0][0]).hexdigest(),B=sha256(items[1][0]).hexdigest()))
    return dict(status='BLOCKER 001 / NO_GO',rows=rows)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('base020',type=Path)
    print(json.dumps(run(p.parse_args().base020.resolve()),indent=2,sort_keys=True))
