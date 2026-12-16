"""Build an explicit-profile standalone PDX lab fixture bound to a city revision."""
from pathlib import Path
import argparse,json,struct
from hashlib import sha256
from pdx_be_writer import emit,LIMIT
from pdx_inspect import inflate,inspect

def sha(b):return sha256(b).hexdigest()
def need(ok,message):
    if not ok: raise ValueError(message)
def bind(mp,receipt,expected_revision):
    r=receipt.read_bytes()
    need(sha(r)==expected_revision,"wrong city receipt")
    d=json.loads(r)
    b=mp.read_bytes()
    need(len(b)>=110 and d['candidate_bytes']==len(b) and d['candidate_sha256']==sha(b),"wrong city MP0")
    return d,struct.unpack_from("<4i",b,94)

def build(mp,receipt,expected_revision,profile,output):
    d,bounds=bind(mp,receipt,expected_revision)
    raw=profile.read_bytes()
    need(len(raw)<=LIMIT,"profile exceeds lab limit")
    p=json.loads(raw)
    need(tuple(p['bounds'])==bounds,"profile bounds differ from MP0")
    need(p.get("dataset")=="KHK.LAB.PDX","detached identity only")
    payload=emit(p)
    logical,_=inflate(payload)
    info=inspect(logical)
    rows=sum(len(c['points']) for c in p['categories'])
    for index in ("primary","secondary"):
        q=info[index]
        need(q['rows']==rows and all(not q.get(k) for k in ('key_mismatches','outside_envelope','category_declared_count_diff','key_order_nonincreasing','unmatched_primary_rows','non_grid_plus_one_header_categories')), "independent "+index+" readback failed")
    need(info['secondary']['matched_primary_rows']==rows,"index streams disagree")
    need(output.name.endswith('.NON_DRIVABLE.pdxlab') and output.parent.resolve()!=mp.parent.resolve(),"detached lab file required")
    with output.open('xb') as f:f.write(payload)
    return dict(mp0_sha256=d['candidate_sha256'], source_sha256=d['inputs']['source_sha256'],
                receipt_sha256=expected_revision, profile_sha256=sha(raw), pdx_sha256=sha(payload),
                physical_bytes=len(payload), rows_per_index=rows, status="LAB_ONLY", native_registration=False,
                city_catalogue_verified=False, city_poi_coverage_verified=False)

if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__)
    for k in ('mp','receipt','expected_revision','profile','output'):
        a.add_argument(k,type=str if k=='expected_revision' else Path)
    print(json.dumps(build(**vars(a.parse_args())),sort_keys=True,indent=2))
