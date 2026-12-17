"""Read-only structural/timing audit of authorized optical DAT banks, no audio decode."""
from collections import Counter
from pathlib import Path
import argparse
import hashlib
import json
import struct

def audit(files):
    if len(files)!=8 or len({p.name[0] for p in files})!=8:
        raise ValueError('Supply eight distinct stock DAT banks')
    all_banks=[]; timing=Counter(); repeated=Counter(); exceptions=[]
    for path in sorted(files):
        raw=path.read_bytes()
        n=int.from_bytes(raw[8:12],'big')
        if not 1<=n<=127 or len(raw)>2_000_000:
            raise ValueError('Unexpected DAT header')
        o=struct.unpack_from(f'>{n+1}I',raw,64)
        if o[0]!=1940 or o[-1]>len(raw) or any(a>=b or a%4 or b%4 for a,b in zip(o,o[1:])):
            raise ValueError('DAT extent or alignment mismatch')
        bank=[raw[a:b] for a,b in zip(o,o[1:])]
        all_banks.append(bank)
        repeated.update(bank)
        for i,s in enumerate(bank):
            value=raw[577+i]
            for q in (800,882):timing[q]+=value==(len(s)+q//2)//q
            if value!=(len(s)+400)//800:exceptions.append([path.name[0],i,len(s),value])
    common=set.intersection(*(set(b) for b in all_banks))
    return dict(scope='optical_DAT_metadata_only',slots=sum(map(len,all_banks)),unique=len(repeated),
                repeated_groups=sum(n>1 for n in repeated.values()),shared=len(common),
                shared_ordinals=[[i for i,s in enumerate(bank) if s in common] for bank in all_banks],
                zero_shared_lengths=sorted(len(s) for s in common if not any(s)),
                timing_nearest_matches=dict(timing),nearest_800_exceptions=exceptions,
                bank_digests={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(files)},
                native_codec=None,native_rate_hz=None,confirmed_spoken_message_ids=0)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('directory',type=Path)
    a=p.parse_args()
    print(json.dumps(audit(list(a.directory.glob('*.DAT'))),indent=2))
