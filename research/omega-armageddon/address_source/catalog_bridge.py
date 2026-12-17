"""Relate prior street claims to verified physical MP0 keys; no address inference."""
from hashlib import sha256
import json
from pathlib import Path
import argparse
from rd_domain import domain


def canon(o):
    return json.dumps(o,ensure_ascii=True,sort_keys=True,separators=(',',':')).encode()


def bind(rd,index,mp0,crosswalk,pins):
    assets={'rd':rd,'index':index,'mp0':mp0,'crosswalk':crosswalk}
    if assets.keys()!=pins.keys() or any(sha256(v).hexdigest()!=pins[k] for k,v in assets.items()):
        raise ValueError('independent revision pins differ')
    claims=json.loads(index)['index']
    keys=domain(rd)
    if set(keys)!=set(claims):
        raise ValueError('RD/index domain differs')
    data=json.loads(crosswalk)
    summary=data['summary']
    records=data['records']
    if (summary['mp0_sha256']!=pins['mp0'] or summary['logical_edges']!=len(records)
            or summary['schema']!='mp0-physical-crosswalk-v1'
            or summary['records_sha256']!=sha256(canon(records)).hexdigest()):
        raise ValueError('wrong physical MP0 crosswalk')
    physical={(w,i):[a,b,dr,h1,h2,cp] for w,i,a,b,dr,h1,h2,cp in records}
    if len(physical)!=len(records):
        raise ValueError('duplicate physical occurrence')
    grouped=[]
    seen=set()
    for ordinal,key in enumerate(keys):
        lookup=claims[key][2]
        occurrences=[]
        for label in sorted(lookup):
            for w,i,_ in lookup[label]:
                if (w,i) in seen or (w,i) not in physical:
                    raise ValueError('ambiguous or missing prior street occurrence')
                seen.add((w,i))
                occurrences.append([w,i,*physical[w,i]])
        grouped.append([ordinal,sorted(occurrences)])
    result=dict(mp0_sha256=pins['mp0'],rd_sha256=pins['rd'],source_sha256=summary['source_sha256'],
                prior_street_claims=len(seen),rd_street_ordinals=len(keys),
                unclaimed_occurrences=len(records)-len(seen),private_rows_sha256=sha256(canon(grouped)).hexdigest(),
                claim_scope='prior_road_name_occurrence_only_not_house_or_intersection',native_accepted=False,release='NO_GO')
    return result,grouped


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('rd','index','mp0','crosswalk','reviewed_pins'):
        p.add_argument(k,type=Path)
    p.add_argument('--local-ledger',type=Path,help='optional private output, do not publish')
    a=p.parse_args()
    report,rows=bind(a.rd.read_bytes(),a.index.read_bytes(),a.mp0.read_bytes(),a.crosswalk.read_bytes(),
                     json.loads(a.reviewed_pins.read_bytes()))
    if a.local_ledger:
        with a.local_ledger.open('xb') as f:
            f.write(canon(dict(summary=report,rows=rows))+b'\n')
    print(json.dumps(report,indent=2,sort_keys=True))
