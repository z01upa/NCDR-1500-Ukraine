"""Aggregate read-only S8 word2 hypotheses by exact stock dataset."""
import struct as st, hashlib as h, json, sys
from pathlib import Path
from collections import Counter,defaultdict
from ncdr_mac.native_container import parts, inflate
from src.readers.ncdx_container import decode_bytes

def scan(dp):
    def get(ext,decompress=False):
        pp=[q for q in dp.iterdir() if q.suffix.upper()=='.'+ext]
        if len(pp)!=1 or not pp[0].is_file():raise ValueError('missing or duplicate role '+ext)
        return decode_bytes(pp[0].read_bytes(),max_logical_bytes=256<<20)[1] if decompress else pp[0].read_bytes()
    mp,rd=get('MP0'),get('RD')
    nrd=st.unpack_from('<I',rd,86)[0]
    if len(rd)!=94+60*nrd:raise ValueError('RD count')
    iof=get('IOF',True)
    ni=(len(iof)-94)//6
    if len(iof)!=94+ni*6:raise ValueError('IOF extent')
    _,rr,_,zz=parts(mp)
    counts=Counter(); high=Counter(); low=Counter(); first=Counter()
    split=defaultdict(Counter)
    byrd={}
    for rec,z in zip(rr,zz,strict=True):
        d=inflate(z,rec[5])
        a,n,b=st.unpack_from('<HHH',d,32)
        if not 46<=a<=b<=len(d) or b-a!=11*n:raise ValueError('S8 extent')
        cnt=st.unpack_from('<H',d,22)[0]
        counts['s8_nonempty_parcels']+=bool(n)
        for edge,f,k,v in st.iter_unpack('<HBII',d[a:b]):
            l,u=v&65535,v>>16
            high[u]+=1;low[l]+=1;first[k]+=1
            counts.update(total=1,flags_nonzero=bool(f),edge_invalid=edge>=cnt,no_word2=not v,
                lo_zero=not l,hi_zero=not u,lo_eq_hi=l==u,lo_gt_hi=l>u,
                lo_even_hi_odd=(l%2==0 and u%2==1),lo_odd_hi_even=(l%2==1 and u%2==0),
                lo_gt_9999=l>9999,hi_gt_9999=u>9999,lo_ff=l==65535,hi_ff=u==65535)
            if k<nrd:
                r0,r1=st.unpack_from('<II',rd,94+60*k)
                counts.update(word2_eq_rd0=v==r0,word2_eq_rd1=v==r1,lo_eq_rd0=l==r0,hi_eq_rd0=u==r0)
            else:counts['outside_RD']+=1
            if k<ni:
                ptr, c=st.unpack_from('<IH',iof,94+6*k)
                counts.update(word2_eq_IOF_ptr=v==ptr,lo_equals_IOF_flags=l==c,hi_equals_IOF_flags=u==c)
                split['implicit_IOF' if not ptr else 'explicit_IOF'].update(total=1,zero=not v,lo_eq_hi=l==u)
            else:counts['outside_IOF']+=1
            prior=byrd.setdefault(k,v)
            counts['word2_differs_from_first_for_same_RD']+=prior!=v
    return dict(scope='AGGREGATE_HYPOTHESIS_TEST_NOT_SEMANTIC_PROOF',mp0_sha256=h.sha256(mp).hexdigest(),parcels=len(rr),rd_count=nrd,iof_count=ni,counts=dict(counts),high_distinct=len(high),low_distinct=len(low),top_high=high.most_common(8),top_low=low.most_common(8),used_rd_count=len(first),iof_split={k:dict(v) for k,v in split.items()})

if __name__=='__main__':
    print(json.dumps({Path(p).parent.name:scan(Path(p)) for p in sys.argv[1:]},indent=2))
