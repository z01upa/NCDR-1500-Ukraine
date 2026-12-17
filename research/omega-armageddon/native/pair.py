"""Additional two-medium consistency gate, not an evidence generator or device test."""
import json
import sys
from pathlib import Path
from hashlib import sha256
import re

BNL_ISO = '0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd'
BNL_MP0 = '5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a'

def unique(items):
    if len(dict(items)) != len(items):
        raise ValueError('duplicate field')
    return dict(items)

def review(a, b, setup, candidate_iso_sha, candidate_mp0_sha):
    """Inputs already passed prior receipt/log checks; independent pins required."""
    if not setup:
        raise ValueError('missing setup')
    if a['recording_sha256'] == b['recording_sha256']:
        raise ValueError('shared capture')
    if candidate_iso_sha == BNL_ISO or candidate_mp0_sha == BNL_MP0:
        raise ValueError('control reused')
    for d, role, image, graph in [(a,'original',BNL_ISO,BNL_MP0),
                                  (b,'candidate',candidate_iso_sha,candidate_mp0_sha)]:
        if not all(type(x) is str and re.fullmatch('[0-9a-f]{64}',x)
                   for x in (image,graph,d['recording_sha256'])):
            raise ValueError('invalid digest')
        if (d['role'],d['image_sha256'],d['mp0_sha256']) != (role,image,graph):
            raise ValueError('wrong media or role')
        if d['setup_sha256'] != sha256(setup).hexdigest():
            raise ValueError('setup changed')
        if d['environment'] != 'NCDR1500' or d['stationary'] is not True or d['unmodified'] is not True:
            raise ValueError('not stationary hardware')
        if len(d['events']) != 12:
            raise ValueError('missing cycle')
        values=[]
        for start in (0,6):
            seq=d['events'][start:start+6]
            if [e['event'] for e in seq] != ['open','read','register','version','address','close']:
                raise ValueError('cycle order')
            if not all(e['success'] is True for e in seq):
                raise ValueError('failed event')
            v=seq[3]
            if type(v['provider_status']) is not int or v['provider_status']!=0:
                raise ValueError('version result')
            value=v['value']
            if type(value) not in (str,int) or not str(value).strip():
                raise ValueError('invalid version type')
            values.append((type(value),value))
        if values[0]!=values[1]:
            raise ValueError('reopen version drift')
    return 'MANUAL_REVIEW_ONLY; NO_GO'

if __name__=='__main__':
    try:
        _,original,candidate,setup,image,graph=sys.argv
        print(review(*(json.loads(Path(p).read_bytes(),object_pairs_hook=unique)
                       for p in (original,candidate)),Path(setup).read_bytes(),image,graph))
    except (OSError,KeyError,TypeError,ValueError) as exc:
        print('NO_GO:',exc,file=sys.stderr)
        sys.exit(2)
    sys.exit(3)
