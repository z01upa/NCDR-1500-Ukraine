"""Isolated original FILESYS W32A entry stops before GetCallerProcess."""
import hashlib,json,struct,sys
from pathlib import Path

def run(rom,recovery,vm_dir):
    sha=lambda b:hashlib.sha256(b).hexdigest()
    assert sha((recovery/'recover_modules.py').read_bytes())=='90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b'
    assert sha((vm_dir/'s4_field_291.py').read_bytes())=='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'
    sys.path[:0]=[str(recovery),str(vm_dir)]
    from recover_modules import Image,ce_blocks
    from s4_field_291 import VM,STACK
    im=Image(rom)
    assert sha(im.b)=='ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906'
    c=next(x for x in im.meta['rom_candidates'] if x['nummods']==154)
    bound={}
    for name in ('filesys.exe','coredll.dll'):
        mod=next(x for x in c['modules'] if x['name']==name)
        count=struct.unpack('<H',im.read(mod['e32_va'],2))[0]
        for i in range(count):
            vs,rv,ps,dp,real,fl=struct.unpack('<6I',im.read(mod['o32_va']+24*i,24))
            b=ce_blocks(im.read(dp,ps))[0] if fl&0x2000 else im.read(dp,min(ps,vs))
            bound[real-(0x2000000 if name=='coredll.dll' else 0)]=b.ljust(vs,b'\0')
    def raw(a,n):
        for start,b in bound.items():
            if start<=a<=start+len(b)-n:return b[a-start:a-start+n]
    def u(b): return int.from_bytes(b,'little')
    assert sha(bound[0x11000])=='c86919a2925f1f687703cc255147371ec7ba3beb522555cbdd3346c6237b3187'
    assert u(raw(0x1101c+9*4,4))==0x124e8 and u(raw(0x2a010,4))==0x1fa9024
    class Filesys(VM):
        def read(self,a,n):
            b=raw(a,n)
            if b is not None: return bytes(self.mem.get(a+i,x) for i,x in enumerate(b))
            return super().read(a,n)
    server=Filesys(bound[0x11000]);server.base=0x11000
    def setup(v):
        v.put(0x16000000,'\\CDROM\\DB\\BNLZ.MP0\0'.encode('utf-16le'))
        v.put(STACK+0x10,struct.pack('<3I',3,0,0))
    try:
        server.run(b'',entry=0x124e8,abi={'r4':0x16000000,'r5':0x80000000,'r6':1,'r7':0},
                   setup=setup,allowed=(0x11000,0x298e0),allowed_extra=((0x1fa1000,0x1fe05d8),),budget=100)
    except ValueError as ex:
        assert str(ex)=='external control transfer fffffd79'
    else:
        raise AssertionError('expected cold-system boundary')
    assert server.steps==42 and server.regs()['PR']==0x12522
    return dict(entry='0x124e8',steps=server.steps,absent_service='GetCallerProcess (0xfffffd79)',returned_handle=False)
if __name__=='__main__':
    print(json.dumps(run(*(Path(p).resolve() for p in sys.argv[1:])),sort_keys=True))
