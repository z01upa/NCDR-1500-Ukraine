"""Unchanged CRT import/leaf controls. No live FILE, no media I/O."""
import hashlib,json,struct,sys
from pathlib import Path
try:
    from native_boundaries import PINS
except ModuleNotFoundError:
    sys.path.insert(0,str(Path(__file__).resolve().parent.parent/"h20_media"))
    from native_boundaries import PINS

def run(root,vd,mp0):
    sha=lambda b: hashlib.sha256(b).hexdigest()
    assert sha((vd/'s4_field_291.py').read_bytes())=='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'
    sys.path.insert(0,str(vd)); from s4_field_291 import VM,OUT
    rom=(root/'decoded/addressed_image.bin').read_bytes()
    assert sha(rom)=='ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906'
    bs={}; ms=[]
    for name in ('NavigationRem.dll','coredll.dll'):
        d=root/'modules'/name; raw=(d/'module.json').read_bytes(); assert sha(raw)==PINS[name]
        m=json.loads(raw); ms.append(m)
        for s in m['sections']:
            b=(d/f"section_{s['index']}.bin").read_bytes(); assert sha(b)==s['sha256']
            bs[s['runtime_va']-0x2000000]=b.ljust(s['virtual_size'],b'\0')
    def mapped(a,n):
        for base,b in bs.items():
            if base<=a<=base+len(b)-n: return b[a-base:a-base+n]
    def num(a,n=4): return int.from_bytes(mapped(a,n),'little')
    def asc(a): return bytes(num(a+i,1) for i in range(next(i for i in range(256) if not num(a+i,1)))).decode('ascii')
    def directory(m,n): return struct.unpack_from('<I',rom,m['toc']['e32_va']-0x8c1f0000+28+8*n)[0]
    n,c=[m['link_base'] for m in ms]
    h=struct.unpack('<IIHHIIIIIII',mapped(c+directory(ms[1],0),40)); _,_,_,_,_,ordinal,nf,nn,ft,nt,ot=h
    exports={num(c+ot+2*i,2)+ordinal:asc(c+num(c+nt+4*i)) for i in range(nn)}
    want={0x10d7008:'fopen',0x10d70b0:'fclose',0x10d70dc:'fread',0x10d7160:'fseek',0x10d7170:'ferror'}; imports={}
    for i in range(100):
        oft,stamp,chain,name,iat=struct.unpack('<5I',mapped(n+directory(ms[0],1)+20*i,20))
        if not any((oft,stamp,chain,name,iat)): break
        if asc(n+name).lower()!='coredll.dll': continue
        for j in range(10000):
            x=num(n+(oft or iat)+4*j); slot=n+iat+4*j
            if not x: break
            if slot in want:
                o=x&0xffff; assert x&0x80000000 and ordinal<=o<ordinal+nf
                target=c+num(c+ft+4*(o-ordinal)); assert exports[o]==want[slot] and target==num(slot)
                imports[hex(slot)]=[o,hex(target),exports[o]]
    assert len(imports)==5
    class Cold(VM):
        def read(self,a,n):
            b=mapped(a,n)
            if b is None: return super().read(a,n)
            assert not any(i in self.mem for i in range(a,a+n)); return b
    def go(entry,abi,allowed,setup=None,stop=None,error=None):
        v=Cold(bs[0xfd1000]);v.base=0xfd1000
        try: v.run(b'',entry=entry,abi=abi,allowed=allowed,setup=setup,budget=200,**({'stop_at':stop} if stop else {}))
        except ValueError as ex:
            if str(ex)!=error: raise
        else: assert error is None
        return v
    rows=[]
    for size,count in ((0,1),(2048,0),(0,0),(1,1)):
        stop=0x1fc9c80 if size and count else None
        v=go(0x1fc9c54,dict(r4=OUT,r5=size,r6=count,r7=0),(0x1fc9c54,0x1fc9d6c),lambda v:v.put(OUT,b'SENTINEL'),stop)
        assert v.read(OUT,8)==b'SENTINEL'
        assert (v.steps==20 and v.pc==0x1fc9c7e) if stop else (v.steps==28 and v.regs()['r0']==0)
        rows.append([size,count,None if stop else 0,v.steps,'before_FILE_metadata' if stop else 'return'])
    quo=[]
    for k in (0,1,10239,10240,10241,20479,20480):
        v=go(0x1fbf6ec,dict(r4=k,r5=10240),(0x1fbf6ec,0x1fbf77c)); assert v.regs()['r0']==k//10240 and v.steps==74
        quo.append([k,10240,v.regs()['r0'],v.steps])
    with mp0.open('rb') as f: assert hashlib.file_digest(f,'sha256').hexdigest()=='5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a'
    path=b'DB\\'+mp0.name.encode('ascii')+b'\0'; err='unmapped operand 00005808/4 at 01fa9a04'
    v=go(0x1fc09e0,dict(r4=0x16000000,r5=0x10bd100),(0x1fa1000,0x1fdffff),lambda v:v.put(0x16000000,path),error=err)
    assert v.steps==87 and v.regs()['PR']==0x1fb0aba
    return dict(imports=imports,inner_fread=rows,quotients=quo,cold_fopen=[path[:-1].decode(),v.steps,err],scope='no live FILE or I/O')
if __name__=='__main__': print(json.dumps(run(*(Path(a).resolve() for a in sys.argv[1:])),sort_keys=True))
