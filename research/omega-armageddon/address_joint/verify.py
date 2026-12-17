"""Review-pinned structural S8, IOF, IL acceptance. Not a native address writer."""
from hashlib import sha256
from pathlib import Path
import struct
import sys
import zlib

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'factory'))
sys.path.insert(0,str(ROOT))
from tools.NCDR224_INDEPENDENT_VERIFIER import read as parcel
from iof.audit import audit as read_lists
from iof.header_pair import header_checks
from s8.contract import read as read_s8

TYPES=('MP0','RD','TYP','IOF','IL')


def blocks(data):
    if len(data)<114 or not data.startswith(b'(*$SIEMENS&^)'):
        raise ValueError('MP0 marker')
    n,=struct.unpack_from('<I',data,86)
    if not 1<=n<=65535 or struct.unpack_from('<H',data,112)!=(n,) or len(data)<114+28*n:
        raise ValueError('MP0 catalog')
    table=list(struct.iter_unpack('<4iIHH',data[114:114+24*n]))
    cursor=114+28*n
    for _,_,_,_,off,raw_n,pack_n in sorted(table,key=lambda r:r[4]):
        if off!=cursor or raw_n<46 or pack_n<1 or off+pack_n>len(data):
            raise ValueError('MP0 extent')
        cursor=off+pack_n
    if cursor!=len(data):
        raise ValueError('MP0 extent')
    for _,_,_,_,off,raw_n,pack_n in table:
        obj=zlib.decompressobj()
        raw=obj.decompress(data[off:off+pack_n],raw_n+1)
        if len(raw)!=raw_n or not obj.eof or obj.unused_data or obj.unconsumed_tail:
            raise ValueError('MP0 zlib')
        yield raw


def verify(inputs, *, pins, reviewed_s8, reviewed_il, check_logical_headers=False):
    """Pins and reviewed ordered tuples must originate outside the candidate.

    S8 tuples: (parcel ordinal, S5 ordinal, RD ordinal, unchanged opaque word).
    IL tuples: (source RD, target RD, packed physical S4 head key).
    This checks identities and order, not runtime lookup, IL membership inference,
    or the meaning of any S8 word. RD/TYP/IOF/IL inputs are logical table bytes.
    """
    if set(inputs)!=set(TYPES) or set(pins)!=set(TYPES):
        raise ValueError('incomplete revision pins')
    if any(sha256(inputs[k]).hexdigest()!=pins[k] for k in TYPES):
        raise ValueError('mixed address revision')
    mp,rd,typ,io,il=(inputs[k] for k in TYPES)
    if len(rd)<94 or len(io)<94:
        raise ValueError('short RD/IOF')
    n,rd_tail=divmod(len(rd)-94,60)
    m,io_tail=divmod(len(io)-94,6)
    if not n or n!=m or rd_tail or io_tail or struct.unpack_from('<I',rd,86)!=(n,):
        raise ValueError('RD/IOF domain')
    expected_header_count=header_checks(rd,io,il)[1] if check_logical_headers else None
    heads=[]
    observed_s8=[]
    for ordinal,raw in enumerate(blocks(mp)):
        g=parcel(raw)
        heads.append({i:g['coordinates'][i] for i in g['nodes']})
        observed_s8.extend((ordinal,*row) for row in read_s8(raw,n,m))
    if tuple(observed_s8)!=tuple(reviewed_s8):
        raise ValueError('S8 reviewed identity/order differs')
    def xy(p,i):
        return heads[p].get(i) if 0<=p<len(heads) else None
    observed_il=[]
    _,explicit,nlabels=read_lists(rd,typ,io,il,xy,observe=lambda *r:observed_il.append(r))
    if check_logical_headers and nlabels!=expected_header_count:
        raise ValueError('decoded IL record count')
    if tuple(observed_il)!=tuple(reviewed_il):
        raise ValueError('IL reviewed identity/order differs')
    return dict(source_pins=dict(pins),parcels=len(heads),s8_rows=len(observed_s8),
                explicit_owners=explicit,il_rows=nlabels,logical_headers_checked=check_logical_headers,city_complete=False,
                native_accepted=False,release='NO_GO')


if __name__=='__main__':
    import argparse
    import json
    p=argparse.ArgumentParser(description=__doc__)
    for k in TYPES:
        p.add_argument(k,type=Path)
    p.add_argument('review',type=Path,help='independently reviewed pins and ordered tuples')
    a=p.parse_args()
    def unique(pairs):
        d=dict(pairs)
        if len(d)!=len(pairs):raise ValueError('duplicate review key')
        return d
    review=json.loads(a.review.read_bytes(),object_pairs_hook=unique)
    if set(review)!= {'pins','s8','il'}:
        raise ValueError('unknown review schema')
    print(json.dumps(verify({k:getattr(a,k).read_bytes() for k in TYPES},
                            pins=review['pins'],reviewed_s8=map(tuple,review['s8']),
                            reviewed_il=map(tuple,review['il']),check_logical_headers=True),indent=2,sort_keys=True))
