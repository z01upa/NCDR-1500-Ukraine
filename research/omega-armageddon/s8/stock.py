"""Small differential readback of pinned private inputs, no row export."""
from pathlib import Path
import json,sys,hashlib,struct
from ncdr_mac.native_container import parts,inflate
from ncdr_mac.zip1 import read_index,iter_decoded_blocks
from contract import read


def check(mp, manifest):
    data=mp.read_bytes()
    disc, = [d for d in manifest['discs'] if d['reference_class']=='REGIONAL_MAP'
             and any(r['sha256']==hashlib.sha256(data).hexdigest() for r in d['inventory'] if r['path']=='DB/'+mp.name)]
    def bind(path):
        row, = [r for r in disc['inventory'] if r['path']=='DB/'+path.name]
        with path.open('rb') as f:
            if hashlib.file_digest(f,'sha256').hexdigest()!=row['sha256']:raise ValueError('revision')
    rd=mp.with_name(mp.stem[:-1]+'.RD')
    io=mp.with_suffix('.IOF')
    bind(rd); bind(io)
    with io.open('rb') as f:
        ix=read_index(f,max_file_bytes=256<<20)
        size=sum(len(b) for _,b in iter_decoded_blocks(f,ix,page_profile='native_equal_size_stored'))
    nr,ar=divmod(rd.stat().st_size-94,60)
    ni,ai=divmod(size-94,6)
    if ar or ai or nr!=ni:raise ValueError('domain')
    _,cat,_,ss=parts(data)
    total=0
    for i in (128,512,2048,3210,4810):
        raw=inflate(ss[i],cat[i][5])
        rows=read(raw,nr,ni)
        off,n=struct.unpack_from('<HH',raw,32)
        if len(rows)!=n or b''.join(struct.pack('<HBII',e,0,r,w) for e,r,w in rows)!=raw[off:off+11*n]:
            raise ValueError('opaque roundtrip')
        total+=n
    if not total:raise ValueError('no coverage')
    print(mp.stem,total)

if __name__=='__main__':
    m=Path(sys.argv[1]).read_bytes()
    if hashlib.sha256(m).hexdigest()!='4f89232db8240787ac4434624b62861d8e7dc9c60e16434b625aec8fa6526724':
        raise ValueError('inventory')
    for p in sys.argv[2:]:check(Path(p),json.loads(m))
