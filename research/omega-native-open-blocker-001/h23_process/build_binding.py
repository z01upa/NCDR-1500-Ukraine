"""Reproduce the canonical H22 binding from exact independent readback receipts."""
from pathlib import Path
import argparse,json,sys
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'h22_process'))
from occurrence_binding import canon,sha,make_binding,require_binding,NEW,NEW_SOURCE
from typed_reissue import NEW_BINDING,need

def run(src,ledger,receipt):
    raw=src.read_bytes()
    d=json.loads(ledger.read_bytes())
    r=receipt.read_bytes()
    s=d['summary']
    need(sha(raw)==NEW_SOURCE==s['source_sha256'],'source drift')
    need(NEW==s['mp0_sha256']==json.loads(r)['artifact']['sha256'],'graph drift')
    rows=d['records']
    verified='b691f308fbf301218b4e7f12d98264da05bb5c08cadf140492afd7af4149519d'
    need(sha(canon(rows))==s['records_sha256']==verified,'crosswalk drift')
    binding,_,_=make_binding(raw,rows,NEW,verified,sha(r))
    require_binding(binding,NEW,NEW_BINDING)
    return binding

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('source','ledger','build_receipt','local_out'):
        p.add_argument(k,type=Path)
    a=p.parse_args()
    b=run(a.source,a.ledger,a.build_receipt)
    with a.local_out.open('xb') as f:
        f.write(canon(b)+b'\n')
    print(sha(canon(b)))
