"""Fresh lab CT/CL/RT/RL from an exact reviewed road-name domain."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

HERE=Path(__file__).resolve().parent
HISTORICAL=HERE.parents[1]/'omega-writer-convergence'/'autonomous'/'modules'
sys.path[:0]=[str(HERE),str(HISTORICAL)]
from address_wrappers import wrap
from channel_audit import audit
from city_cty import verify_city_record
from global_prefix import build
from ncdr_mac.zip1 import decode_bytes
from prefix_readback import check_trie

INDEX_PIN='4f97314f3a98054b390383d7376f221aa1536fb13f62bd27073fe06a50bdb344'
FILES={k:f'Search.NON_DRIVABLE.{k.lower()}lab' for k in ('CT','CL','RT','RL')}


def digest(b):
    return sha256(b).hexdigest()


def build_search(index,cty,rd,*,pins,raw=None):
    checked={k:digest(v) for k,v in dict(index=index,cty=cty,rd=rd).items()}
    if pins!=checked or checked['index']!=INDEX_PIN:
        raise ValueError('independently reviewed source or resource pins differ')
    cty_record=verify_city_record(cty)
    label=cty[128:164].split(b'\0',1)[0]
    idx=json.loads(index)['index']
    keys=sorted(k.encode('ascii') for k in idx)
    if len(keys)!=2548 or any(not k or len(k)>36 or any(not 32<=c<127 for c in k) for k in keys):
        raise ValueError('unreviewed search key domain')
    if len(rd)!=94+60*len(keys) or unpack_from('<HII',rd,84)!=(4,len(keys),len(rd)):
        raise ValueError('invalid fresh logical RD')
    if raw is None:
        rt,rl=build(keys)
        ct=wrap(bytes(84)+pack('<HII',20,2,122)+pack('<BIBII',42,1,1,0,1)+pack('<BIBII',label[0],0,0,0,1))
        cl=wrap(bytes(84)+pack('<HII',19,1,138)+pack('<I36sI',0,label,0))
        raw={FILES[k]:v for k,v in zip(('CT','CL','RT','RL'),(ct,cl,rt,rl))}
    if set(raw)!=set(FILES.values()):
        raise ValueError('unexpected search inventory')
    inputs={k:raw[v] for k,v in FILES.items()}
    result=audit(dict(inputs,CTY=wrap(cty),RD=rd),idx)
    prefix=check_trie(decode_bytes(inputs['RT'])[1],decode_bytes(inputs['RL'])[1],rd,keys)
    if result['tree']['queries']!=2548 or result['unique_source_segments']!=39241:
        raise ValueError('search domain readback count')
    return raw,dict(index_sha256=checked['index'],cty_sha256=checked['cty'],rd_sha256=checked['rd'],
                    cty_record_sha256=cty_record,queries=result['tree']['queries'],
                    unique_source_segments=result['unique_source_segments'],tree=result['tree'],ranges=result['ranges'],
                    prefix=prefix,outputs={k:digest(v) for k,v in sorted(raw.items())},
                    scope='EXACT_LAB_STREET_AND_CITY_INDEXES',address_positions_verified=False,
                    native_accepted=False,release='NO_GO')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('index','cty','rd','pins','output'):
        p.add_argument(k,type=Path)
    p.add_argument('--verify',action='store_true')
    a=p.parse_args()
    raw=None
    if a.verify:
        if a.output.is_symlink() or set(x.name for x in a.output.iterdir())!=set(FILES.values()):
            p.error('unexpected search inventory')
        if any(x.is_symlink() or not x.is_file() for x in a.output.iterdir()):
            p.error('nonregular search resource')
        raw={k:(a.output/k).read_bytes() for k in FILES.values()}
    out,proof=build_search(a.index.read_bytes(),a.cty.read_bytes(),a.rd.read_bytes(),
                           pins=json.loads(a.pins.read_bytes()),raw=raw)
    if not a.verify:
        a.output.mkdir()
        for k,v in out.items():
            with (a.output/k).open('xb') as f:
                f.write(v)
    print(json.dumps(proof,sort_keys=True))
