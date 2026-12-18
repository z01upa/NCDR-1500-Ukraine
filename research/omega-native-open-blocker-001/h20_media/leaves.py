"""Native sector preparation and DEFLATE output drain; no I/O or decompression."""
import hashlib,json,struct,sys
from pathlib import Path
from native_boundaries import PINS

def run(root,vm_dir,original,media):
    sha=lambda b:hashlib.sha256(b).hexdigest()
    if sha((vm_dir/'s4_field_291.py').read_bytes())!='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8':raise ValueError('VM revision')
    sys.path.insert(0,str(vm_dir.resolve()))
    from s4_field_291 import VM,OUT
    bs={}
    for name in ('NavigationRem.dll','coredll.dll'):
        d=root/name
        meta=(d/'module.json').read_bytes()
        if sha(meta)!=PINS[name]:raise ValueError('mapping revision')
        for r in json.loads(meta)['sections']:
            b=(d/f"section_{r['index']}.bin").read_bytes()
            if sha(b)!=r['sha256']:raise ValueError('section revision')
            bs[r['runtime_va']-0x2000000]=b.ljust(r['virtual_size'],b'\0')
    class Cold(VM):
        def read(self,a,n):
            for base,b in bs.items():
                if base<=a<=base+len(b)-n:return b[a-base:a-base+n]
            return super().read(a,n)
    def new():
        v=Cold(bs[0xfd1000]);v.base=0xfd1000;return v
    def signed(r):return struct.unpack('<i',struct.pack('<I',r))[0]
    drains=[]
    for read,write,capacity,expected in [(0,5,5,b'ABCDE'),(6,3,5,b'GHABC'),(6,3,3,b'GHA'),(6,3,0,b'')]:
        v=new();ring,blocks,stream=0x16000000,0x16100000,0x16200000
        def setup(v):
            v.put(ring,b'ABCDEFGH')
            v.put(blocks,bytes(0x28)+struct.pack('<5I',ring,ring+8,ring+read,ring+write,0))
            v.put(stream,bytes(12)+struct.pack('<3I',OUT,capacity,0))
        out,_=v.run(b'',entry=0x10acd88,abi={'r4':blocks,'r5':stream,'r6':0xfffffffb},
                   allowed=(0x10acd88,0x10ace5c),allowed_extra=((0xff87cc,0xff87d2),(0x1fa1000,0x1fdffff)),
                   setup=setup,budget=256)
        code=signed(v.regs()['r0'])
        ptr,remaining,total=struct.unpack('<3I',v.read(stream+12,12))
        assert out[:capacity]==expected and (ptr,remaining,total)==(OUT+capacity,0,capacity)
        assert code==(0 if capacity else -5)
        drains.append(dict(read=read,write=write,capacity=capacity,copy=expected.decode(),status=code,steps=v.steps))
    mp=original.read_bytes()
    if sha(mp)!='5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a':raise ValueError('MP0 revision')
    cases=[]
    with media.open('rb') as disc:
        if hashlib.file_digest(disc,'sha256').hexdigest()!='0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd':raise ValueError('ISO revision')
        for no in (0,1705,1706):
            off,_,stored=struct.unpack_from('<IHH',mp,114+24*no+16)
            for label,(a,n) in [('original',(off,stored)),('aligned_control',(((off+2047)//2048)*2048,4096))]:
                v=new()
                v.run(b'',entry=0x101113a,stop_at=0x101118c,abi={'r12':a,'r8':n},
                      allowed=(0x101113a,0x101118a),budget=128)
                r=v.regs();seek,crop,span=r['r5'],r['r11'],r['r10']
                assert (seek,crop,span)==(a//2048*2048,a%2048,((a%2048+n+2047)//2048)*2048)
                disc.seek(140666880+seek)
                data=disc.read(span)[crop:crop+n]
                assert data==mp[a:a+n] and len(data)==n
                cases.append(dict(type=label,parcel=no,seek=seek,crop=crop,span=span,steps=v.steps,host_sha256=sha(data)))
    return dict(scope='native_preseek_and_output_transfer_host_file_read_only',drains=drains,sector=cases)
if __name__=='__main__':print(json.dumps(run(*(Path(p) for p in sys.argv[1:])),sort_keys=True))
