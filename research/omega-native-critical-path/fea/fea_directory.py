"""Closed FEA directory profile observed on three regional samples, not renderer approval."""
from pathlib import Path
from struct import Struct, unpack_from
from hashlib import sha256
import sys,json,zlib
ROW=Struct('>IIH')
def require(ok,msg):
    if not ok: raise ValueError(msg)

def directory(start,entries):
    """Build a packed directory from independent stored lengths, decoded lengths and counts."""
    pos=start+ROW.size*(len(entries)+1)
    out=bytearray()
    for stored,n,count in entries:
        require(0<=stored<=0xffffffff and 0<=n<=0xffffffff and 0<=count<=65535,'range')
        require((stored==0)==(n==0)==(count==0),'empty marker')
        require(pos+stored<=0xffffffff,'offset overflow')
        out+=ROW.pack(pos,n,count)
        pos+=stored
    return bytes(out)+ROW.pack(pos,0,0)

def check(d):
    require(len(d)>=404 and unpack_from('>I',d,88)[0]==4,'header')
    expected=404
    out=[]
    for i in range(4):
        x,y,X,Y,dx,dy,nx,ny=unpack_from('>8i',d,100+76*i)
        require(x<X and y<Y and min(dx,dy,nx,ny)>0,'dimensions')
        start=unpack_from('>I',d,172+i*76)[0]
        require(start==expected and start+(nx*ny+1)*10<=len(d),'directory span')
        stop=start+nx*ny*10
        expected,n,c=ROW.unpack_from(d,stop)
        require(n==c==0 and expected<=len(d),'terminal marker')
        raw=compressed=declared=0
        entries=[]
        for offset in range(start,stop,10):
            a,n,c,b=unpack_from('>IIHI',d,offset)
            require(stop+10<=a<=b<=expected and n<=64_000_000,'extent')
            if b-a==n:
                raw+=bool(n)
            else:
                compressed+=1
                z=zlib.decompressobj()
                try: buf=z.decompress(d[a:b],n+1)
                except zlib.error as e: raise ValueError('invalid deflate') from e
                require(z.eof and not z.unused_data and len(buf)==n,'zlib span')
                n=len(buf)
            declared+=c
            entries.append((b-a,n,c))
        built=directory(start,entries)
        require(built==d[start:stop+10],'reconstructed directory mismatch')
        out.append(dict(level=i,slots=nx*ny,raw=raw,compressed=compressed,declared=declared,directory_bytes=len(built)))
    require(expected==len(d),'end of file')
    return out

def run(path):
    data=path.read_bytes()
    levels=check(data)
    for off in (88,172,404,404+535*626*10+9,len(data)):
        d=bytearray(data)
        if off==len(d):d+=b'X'
        else:d[off]^=1
        try:check(d)
        except ValueError:continue
        raise AssertionError('mutation retained')
    return dict(stock_sha256=sha256(data).hexdigest(),levels=levels,negative_rejections=5,
                scope='physical directories plus raw/zlib boundaries; record counts supplied, not geometry validation',native_acceptance=False)
if __name__=='__main__':
    print(json.dumps([run(Path(p)) for p in sys.argv[1:]],indent=2))
