"""Verify address street-domain survival only, not physical RD rebinding."""
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import sys

def domain(rd):
    if len(rd)<94:raise ValueError('RD header')
    typ,count,extent=unpack_from('<HII',rd,84)
    if typ!=4 or len(rd)!=extent or extent!=94+60*count:raise ValueError('RD extent')
    keys=[rd[p+24:p+60].split(b'\0',1)[0].decode('ascii') for p in range(94,extent,60)]
    if keys!=sorted(set(keys)) or '' in keys:raise ValueError('invalid RD key domain')
    return keys

def compare(keys, source_index, rows):
    if set(keys)!=set(source_index):raise ValueError('RD/index domain differs')
    edge_label={}
    for key, (_,_, labels) in source_index.items():
        for label, occurrences in labels.items():
            for w,i,_ in occurrences:
                if (w,i) in edge_label:raise ValueError('ambiguous prior source address identity')
                edge_label[w,i]=key
    new=set()
    for w,i,a,b in rows:
        if (w,i) in new:raise ValueError('duplicate target occurrence')
        new.add((w,i))
    unresolved=defaultdict(int)
    for e in edge_label.keys()-new:unresolved[edge_label[e]]+=1
    return dict(keys=len(keys), bound_prior_occurrences=len(edge_label),
                prior_occurrences_absent=sum(unresolved.values()),
                keys_with_absent_occurrences=len(unresolved),
                target_occurrences_without_prior_address_claim=len(new-edge_label.keys()),
                native=False, status='NO_GO')

def pinned(p,expected):
    b=p.read_bytes()
    if sha256(b).hexdigest()!=expected:raise ValueError('pin mismatch')
    return b

def run(rd,index,folder):
    r=pinned(rd,'1f43abce3f4f1cce30a7e2a01b4e1d4c1faa7a0e65599ccdb311e2aec257eca9')
    original=json.loads(pinned(index,'4f97314f3a98054b390383d7376f221aa1536fb13f62bd27073fe06a50bdb344'))
    digest='baf288f76fb7bdcd5da2cd74ac018c1786261e8414c75b3e00301d7a04e2e688'
    pinned(folder/'Region.NON_DRIVABLE_FIXTURE.mp0lab',digest)
    receipt=json.loads((folder/'LAB_REVISION.json').read_bytes())
    if receipt['artifact']['sha256']!=digest:raise ValueError('receipt pin')
    return compare(domain(r),original['index'],receipt['source']['retained_way_segment_node_ids'])

if __name__=='__main__':print(json.dumps(run(*map(Path,sys.argv[1:])), indent=2))
