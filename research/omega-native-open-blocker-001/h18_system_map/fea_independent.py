"""Strict two-implementation host decoding for pinned original and H6 FEA."""
import ctypes as C
import hashlib as H
import json
from pathlib import Path
import struct as S
import sys
import zipfile
import zlib as Z

def audit(b):
    d=C.CDLL('libdeflate.so.0')
    d.libdeflate_alloc_decompressor.restype=C.c_void_p
    d.libdeflate_free_decompressor.argtypes=[C.c_void_p]
    f=d.libdeflate_zlib_decompress_ex
    f.argtypes=[C.c_void_p,C.c_char_p,C.c_size_t,C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t),C.POINTER(C.c_size_t)]
    f.restype=C.c_int
    ctx=d.libdeflate_alloc_decompressor()
    if not ctx: raise MemoryError('libdeflate')
    def exact(p,n):
        if not 0<n<=1_000_000: raise ValueError('extent')
        out=C.create_string_buffer(n); used=C.c_size_t(); got=C.c_size_t()
        if f(ctx,p,len(p),out,n,C.byref(used),C.byref(got)) or (used.value,got.value)!=(len(p),n):
            raise ValueError('extent or stream')
        return out.raw
    h=H.sha256(); counts=[]; sample=None
    try:
        levels,=S.unpack_from('>I',b,88)
        if levels not in range(1,9): raise ValueError('levels')
        for i in range(levels):
            p=100+76*i
            nx,ny=S.unpack_from('>II',b,p+24)
            start,=S.unpack_from('>I',b,p+72)
            end=start+10*(nx*ny+1)
            assert p+76<=start<end<=len(b)
            rows=list(S.iter_unpack('>IIH',b[start:end]))
            assert rows[0][0]==end and rows[-1][1:]==(0,0)
            raw=compressed=empty=0; bt={}
            for (x,n,k),(y,_,_) in zip(rows,rows[1:]):
                assert end<=x<=y<=len(b)
                if x==y:
                    assert n==k==0
                    empty+=1;continue
                assert k and n>=y-x>0
                if y-x==n:
                    raw+=1;continue
                p=b[x:y]; q=exact(p,n)
                assert q==Z.decompress(p) and Z.adler32(q)==int.from_bytes(p[-4:],'big')
                sample=sample or (p,n)
                assert p[:2]==b'\x78\xda'
                kind=(p[2]>>1)&3; bt[kind]=bt.get(kind,0)+1
                compressed+=1;h.update(q)
            counts.append(dict(compressed=compressed,raw=raw,empty=empty,first_block=bt))
        rejected=[]
        p,n=sample
        for tag,data,size in [('short',p[:-1],n),('tail',p+b'!',n),('checksum',p[:-1]+bytes([p[-1]^1]),n),
                              ('small',p,n-1),('large',p,n+1)]:
            try: exact(data,size)
            except ValueError: rejected.append(tag)
            else: raise ValueError('accepted '+tag)
        return dict(levels=counts,output_sha256=h.hexdigest(),rejected=rejected)
    finally:
        d.libdeflate_free_decompressor(ctx)

def run(original,kharkiv,greater):
    results=[]
    for name,path,zip_pin,fea_pin in [
      ('BeNeLux',original,None,'dd2f2c4e33c8d74dfd16b759b6280076176e2b9b3e2c2535f30761850d75508b'),
      ('Kharkiv H6',kharkiv,'fb7cf48803bdf46e1b896495904842e889693e57408d590c742b90b4c0e2ac1d','53bb0b33e7831c51dd5c62795bdb53f6ddca5b7e71c3d3031b0b53ab166c1054'),
      ('Kharkiv-Pisochyn H6',greater,'b1acf45d4e04e9dc44ccbd62a81aeec403db69972fe87614363fa3ab56c8555c','941b99c321d788caa78709790bb93cd1deef668b7cf322aec6d77648d072940d')]:
        if zip_pin:
            if H.sha256(path.read_bytes()).hexdigest()!=zip_pin: raise ValueError('wrong archive')
            with zipfile.ZipFile(path) as a:
                [member]=[x for x in a.namelist() if x.endswith('.fealab')]
                b=a.read(member)
        else: b=path.read_bytes()
        if H.sha256(b).hexdigest()!=fea_pin: raise ValueError('wrong FEA')
        results.append(dict(input=name,**audit(b)))
    return dict(scope='host_only',controls=results)

if __name__=='__main__':
    print(json.dumps(run(*(Path(x) for x in sys.argv[1:])),sort_keys=True))
