"""Audit real, explicit same-coordinate stock S5 links without emitting map data."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys
from ncdr_mac.native_container import parts,inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read

def main():
    data=Path(sys.argv[1]).read_bytes()
    expected='73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e'
    if sha256(data).hexdigest()!=expected:raise ValueError('stock pin mismatch')
    _,rows,_,streams=parts(data)
    c=Counter(); length=Counter()
    for row,z in zip(rows,streams,strict=True):
        g=read(inflate(z,row[5]))
        for e in g['edges']:
            (fa,a),(fb,b)=e['ends']
            if fa or fb:continue
            if a==b:
                c['same_local_key']+=1
            elif g['coordinates'][a]==g['coordinates'][b]:
                c['different_local_keys_equal_xy']+=1
                n=e['length_word']
                c['positive_s5' if n>0 else 'zero_s5']+=1
                length[n]+=1
    print(json.dumps(dict(stock_sha256=expected,blocks=len(rows),counts=c,
      length_buckets={'min':min(length,default=None),'max':max(length,default=None),'equal_one':length[1]},
      scope='stock intra-parcel encoded topology only; no interpretation of travel or measured zero distance',
      route_proven=False,release='NO_GO'),indent=2,sort_keys=True))

if __name__=='__main__':main()
