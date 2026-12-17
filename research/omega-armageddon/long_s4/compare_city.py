"""Check the source occurrence delta between two independently verified builds."""
import argparse
import csv
import io
from hashlib import file_digest, sha256
import json
from pathlib import Path


def load(folder):
    doc=json.loads((folder/'LAB_REVISION.json').read_text())
    with (folder/'Region.NON_DRIVABLE_FIXTURE.mp0lab').open('rb') as f:
        digest=file_digest(f,'sha256').hexdigest()
    if digest!=doc['artifact']['sha256'] or doc['drivable'] is not False or doc['release']!='NO_GO':
        raise ValueError('unexpected artifact or release status')
    return doc


CSV_SHA256='35ebf603bf9b1e25fa0c0e5491676f0606a37280f10d6d66479d048cf5479c19'


def roster(path):
    raw=path.read_bytes()
    if sha256(raw).hexdigest()!=CSV_SHA256:
        raise ValueError('unexpected independent omission roster')
    rows={}
    for r in csv.DictReader(io.StringIO(raw.decode('utf-8-sig'))):
        if r['reason_code']!='MUNICIPAL_CORE:degree_above_4':
            continue
        key=(int(r['way_id']),int(r['segment_index_0']))
        if key in rows:
            raise ValueError('duplicate omission roster key')
        rows[key]=tuple(sorted((int(r['node_a']),int(r['node_b']))))
    if len(rows)!=242:
        raise ValueError('unexpected omission roster size')
    return rows


def check(old,new,wanted):
    def occurrence(rows):
        d={(w,i):(a,b) for w,i,a,b in rows}
        if len(d)!=len(rows):
            raise ValueError('duplicate source occurrence')
        return d
    def exclusions(rows):
        d={(w,i):why for w,i,why in rows}
        if len(d)!=len(rows):
            raise ValueError('duplicate exclusion')
        return d
    a,b=old['source'],new['source']
    if (a['source_sha256']!=b['source_sha256'] or old['profile']!='LAB_GEOMETRY_ONLY'
            or new['profile']!='LAB_LONG_S4_GEOMETRY_ONLY'):
        raise ValueError('wrong source or profile')
    before,after=[occurrence(s['retained_way_segment_node_ids']) for s in (a,b)]
    missing,remainder=[exclusions(s['excluded_segments']) for s in (a,b)]
    if before.keys() & missing.keys() or after.keys() & remainder.keys():
        raise ValueError('retained occurrence also excluded')
    expected={k for k in missing if missing[k]=='degree_above_4'}
    if (expected!=wanted.keys() or any(after.get(k)!=v for k,v in wanted.items())
            or after.keys()-before.keys()!=expected or any(after.get(k)!=v for k,v in before.items())
            or remainder!={k:v for k,v in missing.items() if k not in expected}):
        raise ValueError('unexpected source topology delta')
    if any(len(r)!=x['artifact']['independent_logical_edges'] for r,x in ((before,old),(after,new))):
        raise ValueError('independent edge count mismatch')
    return dict(source_sha256=a['source_sha256'], retained=len(before),
                restored=len(expected), remaining=len(remainder))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('baseline',type=Path)
    p.add_argument('candidate',type=Path)
    p.add_argument('pinned_omission_csv',type=Path)
    a=p.parse_args()
    print(json.dumps(check(load(a.baseline),load(a.candidate),roster(a.pinned_omission_csv)),sort_keys=True))
