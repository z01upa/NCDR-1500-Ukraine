"""Read two pinned MP0s; compare the native Adler leaf to an independent read."""
import hashlib,json,struct,sys,zlib
from pathlib import Path

def sha(x):return hashlib.sha256(x).hexdigest()

def decode(packed,size):
    cmf,flg=packed[:2]
    if cmf&15!=8 or cmf>>4>7 or (cmf*256+flg)%31 or flg&32:
        raise ValueError('not a supported RFC1950 stream')
    d=zlib.decompressobj(wbits=-15)
    body=packed[2:-4]
    plain=d.decompress(body,size+1)
    if not d.eof or d.unused_data or d.unconsumed_tail or len(plain)!=size:
        raise ValueError('wrong raw DEFLATE extent')
    a,b=1,0
    for byte in plain:
        a=(a+byte)%65521
        b=(b+a)%65521
    if (b<<16|a)!=int.from_bytes(packed[-4:],'big'):
        raise ValueError('Adler trailer mismatch')
    return plain,b<<16|a

def run(root,vm_dir,author,original):
    if sha((vm_dir/'s4_field_291.py').read_bytes())!='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8':
        raise ValueError('VM revision')
    pins=(
        ('NavigationRem.dll',0,0xfd1000,None,'91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9'),
        ('NavigationRem.dll',2,0x10d7000,497977,'f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3'),
        ('coredll.dll',0,0x1fa1000,None,'9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f'),
    )
    blocks={}
    for mod,sec,base,width,digest in pins:
        s=(root/mod/f'section_{sec}.bin').read_bytes()
        if sha(s)!=digest: raise ValueError('stock code revision')
        blocks[base]=s.ljust(width or len(s),b'\0')
    sys.path.insert(0,str(vm_dir.resolve()))
    from s4_field_291 import VM,NODE
    class Cold(VM):
        def read(self,a,n):
            for base,raw in blocks.items():
                if base<=a<=base+len(raw)-n: return raw[a-base:a-base+n]
            return super().read(a,n)
    def native(data,seed=1):
        v=Cold(blocks[0xfd1000]);v.base=0xfd1000
        v.run(data,entry=0x109c75c,abi={'r4':seed,'r5':NODE,'r6':len(data)},
              allowed=((0x109c75c),(0x109c856)),
              allowed_extra=((0xff88b0,0xff88b6),(0x1fa1000,0x1fdffff)),
              budget=2500000)
        return v.regs()['r0'],v.steps
    parsed=[]
    for name,path,parcel,pin in [
      ('author',author,40,'baf288f76fb7bdcd5da2cd74ac018c1786261e8414c75b3e00301d7a04e2e688'),
      ('BeNeLux',original,0,'5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a')]:
        mp=path.read_bytes()
        if sha(mp)!=pin: raise ValueError('MP0 revision')
        at,size,stored=struct.unpack_from('<IHH',mp,114+24*parcel+16)
        assert 0<at<at+stored<=len(mp)
        packed=mp[at:at+stored]
        plain,adler=decode(packed,size)
        result,steps=native(plain)
        if result!=adler: raise ValueError('stock Adler result differs')
        first,_=native(plain[:1025])
        continuation,_=native(plain[1025:],first)
        if continuation!=result: raise ValueError('stock seeded Adler differs')
        bad=packed[:-1]+bytes([packed[-1]^1])
        try: decode(bad,size)
        except ValueError as exc:
            if str(exc)!='Adler trailer mismatch': raise
        else: raise ValueError('bad checksum was accepted by independent reader')
        parsed.append(dict(input=name,parcel=parcel,stored=stored,logical=size,plaintext_sha256=sha(plain),
                           stock_adler=f'{result:08x}',stock_steps=steps,seeded_split_verified=True,
                           invalid_trailer_rejected_by_host=True))
    return dict(scope='host_raw_DEFLATE_plus_stock_Adler_leaf_on_plaintext_not_native_inflate', controls=parsed)

if __name__=='__main__':
    print(json.dumps(run(*(Path(x) for x in sys.argv[1:])),sort_keys=True))
