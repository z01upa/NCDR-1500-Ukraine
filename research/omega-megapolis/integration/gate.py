"""Diagnostic only: binds archived non-drivable outputs, always denies release."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

SOURCE = "b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52"
BLOCKERS = ["transport semantics","native media registration","DBVersion","exact DB CoLocation",
            "native address route","CID and stock voice","optical reference and physical acceptance"]

def sha(p):
    with p.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()

def check(root, lane, source, fixture, receipt):
    ref=json.loads((root/'PINNED.json').read_text())[lane]
    for key,p,expected in [('source',source,SOURCE),('fixture',fixture,ref['fixture_sha256']),
                           ('receipt',receipt,ref['receipt_sha256'])]:
        if p.is_symlink() or not p.is_file() or sha(p)!=expected:
            raise ValueError(key + ': missing, changed or mixed-revision input')
    r=json.loads(receipt.read_text())
    a=r['artifact']
    if (a['parcels'],a['sha256'],a['bytes'])!=(int(lane),ref['fixture_sha256'],fixture.stat().st_size):
        raise ValueError('geometry receipt does not match exact fixture')
    if any(a[x] is not False for x in ('native_metric_values_serialized',
                                       'native_turn_rules_serialized','traffic_directions_serialized')):
        raise ValueError('unsupported native claims')
    return dict(release='NO_GO', status='GEOMETRY_RECEIPT_MATCH', lane=lane,
                fixture_sha256=a['sha256'], source_sha256=SOURCE, blockers=BLOCKERS)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('lane',choices=['70','98'])
    for k in ('source','fixture','receipt'):
        p.add_argument(k,type=Path)
    q=p.parse_args()
    try:
        out=check(Path(__file__).resolve().parent,q.lane,q.source,q.fixture,q.receipt)
    except (ValueError,OSError,KeyError,TypeError) as exc:
        out=dict(release='NO_GO',status='REJECTED',detail=str(exc))
    print(json.dumps(out,sort_keys=True))
    return 2

if __name__=='__main__':
    sys.exit(main())
