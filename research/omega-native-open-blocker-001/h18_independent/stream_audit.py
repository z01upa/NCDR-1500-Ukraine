# Read-only audit of the three SHA-pinned map containers. No native execution.
import mmap, struct, json, zlib, collections, hashlib, zipfile, sys
from pathlib import Path
def iso_dir(mm, lba, size):
    data=mm[lba*2048:lba*2048+size]
    pos=0; out={}
    while pos<len(data):
        n=data[pos]
        if not n:
            pos=(pos//2048+1)*2048;continue
        r=data[pos:pos+n]; pos+=n
        name=r[33:33+r[32]].decode('ascii',errors='replace').split(';')[0]
        if name not in ('\x00','\x01'):
            out[name]=(struct.unpack_from('<I',r,2)[0],struct.unpack_from('<I',r,10)[0])
    return out

def streams(data,kind):
    out=[]
    if kind=='MP0':
        n=struct.unpack_from('<H',data,112)[0]
        start=114+28*n
        rows=[struct.unpack_from('<IHH',data,114+24*i+16) for i in range(n)]
        cursor=start
        for off,logical,physical in sorted(rows):
            assert off==cursor and 0<logical<=65535 and physical>0
            cursor+=physical
        assert cursor==len(data)
        return [(0,i,*r) for i,r in enumerate(rows)]
    n=struct.unpack_from('>I',data,88)[0]
    assert 1<=n<=8
    for level in range(n):
        at=100+76*level
        nx,ny=struct.unpack_from('>II',data,at+24)
        directory=struct.unpack_from('>I',data,at+72)[0]
        assert 0<nx*ny<=500000
        rows=list(struct.iter_unpack('>IIH',data[directory:directory+10*(nx*ny+1)]))
        assert len(rows)==nx*ny+1
        for i,((off,logical,count),(next_off,_,_)) in enumerate(zip(rows,rows[1:])):
            assert 0<=off<=next_off<=len(data)
            if logical:
                assert count>0 and next_off>off
                out.append((level,i,off,logical,next_off-off))
            else:
                assert count==0 and next_off==off
    return out

def check_streams(data,kind):
    rows=streams(data,kind)
    counts=collections.Counter(); headers=collections.Counter()
    packed_total=logical_total=0
    for level,i,off,n,m in rows:
        assert 0<m<=len(data)-off and 0<n<=2**20
        b=data[off:off+m]
        if n==m:
            counts['direct']+=1
            decoded=b
        else:
            d=zlib.decompressobj()
            decoded=d.decompress(b,n+1)
            assert d.eof and not d.unused_data and not d.unconsumed_tail and len(decoded)==n,(kind,level,i,n,m)
            counts['zlib']+=1
            headers[b[:2].hex()]+=1
        assert len(decoded)==n
        packed_total+=m;logical_total+=n
    return dict(blocks=len(rows),**counts,stored_bytes=packed_total,logical_bytes=logical_total,zlib_headers=dict(headers))


def main(iso, city, greater):
    expected = (
        '0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd',
        'fb7cf48803bdf46e1b896495904842e889693e57408d590c742b90b4c0e2ac1d',
        'b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c')
    for path, digest in zip((iso,city,greater),expected):
        with open(path,'rb') as f:
            if hashlib.file_digest(f,'sha256').hexdigest()!=digest:
                raise ValueError('wrong input revision')
    result={}
    with open(iso,'rb') as f,mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ) as mm:
        root=iso_dir(mm,struct.unpack_from('<I',mm,32768+158)[0],struct.unpack_from('<I',mm,32768+166)[0])
        db=iso_dir(mm,*root['DB'])
        result['BeNeLux']={}
        for kind in ('MP0','FEA'):
            off,size=db['BNLZ.'+kind]
            data=mm[off*2048:off*2048+size]
            result['BeNeLux'][kind]=check_streams(data,kind)
    for name,path in [('Kharkiv',city),('Greater',greater)]:
        with zipfile.ZipFile(path) as z:
            manifest=json.loads(z.read('H6-MANIFEST.json'))
            result[name]={k:check_streams(z.read(manifest['resources'][k]['path']),k) for k in ('MP0','FEA')}
    return result
if __name__=='__main__':
    if not __debug__: raise RuntimeError('do not run with -O')
    print(json.dumps(main(*sys.argv[1:]),indent=2))
