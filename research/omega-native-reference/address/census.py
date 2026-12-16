"""Read only the stated stock resources; emit aggregate structure, not names or payload."""
import struct as st, hashlib as h, json, sys
from collections import Counter
from pathlib import Path
from ncdr_mac.native_container import parts,inflate
from src.readers.ncdx_container import decode_bytes

def need(cond,msg):
    if not cond:raise ValueError(msg)
def dec(raw):
    return decode_bytes(raw,max_logical_bytes=256<<20)[1] if raw[:4]==b'zip\x01' else raw

def parcels(raw,rd_count=None,iof_count=None):
    _, rows, _, streams=parts(raw)
    q=Counter()
    for r,s in zip(rows,streams,strict=True):
        parcel=inflate(s,r[5])
        need(len(parcel)>=46,'parcel directory truncated')
        dirs=list(st.iter_unpack('<HH',parcel[:44]))
        need(46<=dirs[0][0] and sorted(x for x,n in dirs)==[x for x,n in dirs] and dirs[-1][0]<=len(parcel),'parcel offsets')
        a,n=dirs[8]; b=dirs[9][0]
        need(b-a==11*n,'S8 extent differs from eleven-byte records')
        q['s8_entries']+=n;q['s8_bytes']+=b-a
        q['s8_nonempty_blocks']+=bool(n)
        for edge,flag,k,v in st.iter_unpack('<HBII',parcel[a:b]):
            q['edge_below_local_S5_count']+=edge<dirs[5][1]
            q['tag_nonzero']+=bool(flag)
            q['first_word_within_RD_count']+=rd_count is not None and k<rd_count
            q['first_word_within_IOF_count']+=iof_count is not None and k<iof_count
            q['second_word_nonzero']+=bool(v)
    return dict(blocks=len(rows),**q)

def addresses(files):
    inp={k:v for k,v in files.items() if k!='MP0'}
    need(set(inp)=={'RD','CTY','CT','CL','RT','RL','IL','IOF'},'exactly eight expected address extensions')
    logical={k:dec(v) for k,v in inp.items()}
    stats={}
    for k,v in logical.items():
        need(len(v)>=94,'short logical header')
        stats[k]=dict(sha256=h.sha256(inp[k]).hexdigest(),physical_bytes=len(inp[k]),logical_bytes=len(v),
                      type_word=st.unpack_from('<H',v,84)[0],count_word=st.unpack_from('<I',v,86)[0])
    for k,stride in dict(RD=60,CTY=178,CT=14,CL=44,RL=61,IOF=6).items():
        row=stats[k]
        row['exact_stride_count_match']=row['logical_bytes']==94+stride*row['count_word']
    ix,il=logical['IOF'],logical['IL']; need((len(ix)-94)%6==0,'IOF record tail')
    n=(len(ix)-94)//6
    q=Counter(); at=94
    for owner,(ptr,count) in enumerate(st.iter_unpack('<IH',ix[94:])):
        if not ptr:
            q['implicit']+=1;q['implicit_without_high_bit']+=not count&32768
            continue
        q['explicit']+=1
        need(ptr==at and 0<count<32768,'noncontiguous or invalid explicit span')
        for _ in range(count):
            need(ptr+11<len(il),'IL prefix at EOF')
            target=st.unpack_from('<I',il,ptr)[0]
            q['entries']+=1;q['outside_IOF_ordinal']+=target>=n;q['self_target']+=target==owner
            ptr=il.index(0,ptr+11)+1
        at=ptr
    q['tail']=len(il)-at
    mp=files['MP0']
    return dict(scope='STATIC_AGGREGATE_ONLY_NOT_NATIVE_REGISTRATION',resources=stats,
                links=dict(q),mp0_sha256=h.sha256(mp).hexdigest(),
                s8=parcels(mp,stats['RD']['count_word'],n))

def iso(path):
    from optical_paths import read_image
    toc=read_image(path)
    target={'RD','CTY','CT','CL','RT','RL','IL','IOF','MP0'}
    found={}
    with path.open('rb') as fd:
        for name,r in toc['nodes'].items():
            ext=Path(name.split(';')[0]).suffix[1:].upper()
            if ext not in target or r['kind']!='file':continue
            need(ext not in found and 0<r['size']<=128<<20,'duplicate or oversized directory entry')
            fd.seek(r['lba']*2048)
            raw=fd.read(r['size'])
            need(h.sha256(raw).hexdigest()==r['sha256'],'extent hash drift')
            found[ext]=raw
    need(set(found)==target,'missing required resources')
    return found

if __name__=='__main__':
    stock=addresses({p.suffix[1:].upper():p.read_bytes() for p in Path(sys.argv[1]).iterdir() if p.suffix[1:].upper() in {'RD','CTY','CT','CL','RT','RL','IL','IOF','MP0'}})
    b=Path(sys.argv[2]).read_bytes()
    candidate=dict(scope='MP0_ONLY',mp0_sha256=h.sha256(b).hexdigest(),s8=parcels(b))
    need(candidate['mp0_sha256']=='947b2d1b1980a148ae22bebbc409b17eec6ec18dc5329720d171a8e58da2c3c2','candidate pin')
    print(json.dumps(dict(stock=stock,candidate=candidate),indent=2,sort_keys=True))
