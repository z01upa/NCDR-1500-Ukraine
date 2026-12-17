"""Stratified stock S5 observation. Emits counts only; not an encoder."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'factory'))
from tools.NCDR224_INDEPENDENT_VERIFIER import read

def audit(blob,pin,limit):
    if sha256(blob).hexdigest()!=pin or not blob.startswith(b'(*$SIEMENS&^)'):
        raise ValueError('wrong stock MP0 pin')
    count,=struct.unpack_from('<I',blob,86)
    if not 1<=limit<=count<=65535 or struct.unpack_from('<H',blob,112)!=(count,) or 114+28*count>len(blob):
        raise ValueError('catalog size or sample size')
    table=list(struct.iter_unpack('<4iIHH',blob[114:114+24*count]))
    off=114+28*count
    for t in sorted(table,key=lambda t:t[4]):
        if t[4]!=off or not t[5] or not t[6]:raise ValueError('MP0 extents')
        off+=t[6]
    if off!=len(blob):raise ValueError('MP0 extent mismatch')
    stats=Counter()
    metrics=[]
    for i in range(limit):
        oid=(2*i+1)*count//(2*limit)
        off,raw_n,packed=table[oid][4:]
        stream=zlib.decompressobj()
        raw=stream.decompress(blob[off:off+packed],raw_n+1)
        if len(raw)!=raw_n or not stream.eof or stream.unused_data or stream.unconsumed_tail:
            raise ValueError('MP0 stream extent')
        try:g=read(raw)
        except ValueError:
            stats['rejected_in_sample']+=1
            continue
        stats['decoded_in_sample']+=1
        for e in g['edges']:
            (a,u),(b,v)=e['ends']
            xy=lambda foreign,j:(g['secondary'] if foreign else g['coordinates'])[j]
            stats['foreign' if a or b else 'local']+=1
            if xy(a,u)==xy(b,v):
                if a or b:stats['equal_xy_foreign']+=1
                elif u==v:stats['equal_xy_same_head']+=1
                else:
                    stats['equal_xy_distinct_local_heads']+=1
                    metrics.append(e['length_word'])
    return dict(stock_sha256=pin,total_parcels=count,sampled=limit,counts=stats,
                equal_xy_distinct_raw_words=sorted(metrics),native_units_proven=False,release='NO_GO')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('stock',type=Path)
    p.add_argument('expected_sha256')
    p.add_argument('--sample',type=int,default=256)
    a=p.parse_args()
    print(json.dumps(audit(a.stock.read_bytes(),a.expected_sha256,a.sample),indent=2,sort_keys=True))
