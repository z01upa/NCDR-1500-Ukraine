"""Conservative stock Atlas dependency probe; no renderer, shims or fake handles."""
import hashlib
import json
from pathlib import Path
import struct
import sys

PINS = {
 ('GFX.dll',0): '128d2c12121044a6f6c96d015175dc1c8585676ae415bc998db5ff407d18bcaa',
 ('GFX.dll',1): 'c6b87f44d2d666eb5d169e8ca5ca096fe6f2d485dd665210915105ee0caafbf5',
 ('NavigationRem.dll',0): '91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9',
 ('NavigationRem.dll',1): '87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751',
 ('NavigationRem.dll',2): 'f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3',
 ('coredll.dll',0): '9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f',
}

def run(root, vm_dir):
    def sha(data): return hashlib.sha256(data).hexdigest()
    if sha((vm_dir/'s4_field_291.py').read_bytes()) != '9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8':
        raise ValueError('interpreter revision')
    sys.path.insert(0, str(vm_dir.resolve()))
    from s4_field_291 import VM
    blocks = {}
    for (name, sec), pin in PINS.items():
        meta = json.loads((root/name/'module.json').read_text())['sections'][sec]
        raw = (root/name/f'section_{sec}.bin').read_bytes()
        if sha(raw) != pin: raise ValueError('stock module revision')
        blocks[meta['runtime_va']-0x2000000] = raw.ljust(meta['virtual_size'], b'\0')
    class Cold(VM):
        def read(self, a, n):
            for base, raw in blocks.items():
                if base <= a and a+n <= base+len(raw):
                    return bytes(self.mem.get(i, raw[i-base]) for i in range(a,a+n))
            return super().read(a,n)
    v = Cold(blocks[0xfd1000])
    v.base=0xfd1000
    def read(a,n): return v.read(a,n)
    def u(a): return int.from_bytes(read(a,4),'little')
    def cs(a, limit=128):
        buf=[]
        for i in range(limit):
            c=read(a+i,1)
            if c==b'\0': return b''.join(buf).decode('ascii')
            buf.append(c)
        raise ValueError('unterminated stock string')
    imports={}
    for desc in (0x139e158,0x139e1a8):
        lookup, _, _, name, iat=struct.unpack('<5I',read(desc,20))
        name=cs(0x1370000+name)
        entries={}
        for j in range(128):
            item=u(0x1370000+(lookup or iat)+4*j)
            if not item: break
            label=f'ordinal:{item&0xffff}' if item&0x80000000 else cs(0x1370000+item+2)
            entries[label]=hex(0x1370000+iat+4*j)
        else: raise ValueError('unterminated imports')
        imports[name]=entries
    assert imports['GDISUB.dll']['DDPolylineHQ']=='0x139f148'
    assert imports['DDRAW.dll']['DirectDrawCreate']=='0x139f134'
    assert u(0x138c358+0x0c)==0x1373924 and u(0x138c358+0x1c)==0x13759c0
    try:
        v.run(b'',entry=0x101c084,allowed=(0xfd1000,0x10b3fff),
              allowed_extra=((0x1fa1000,0x1fe0fff),),budget=800)
    except ValueError as exc:
        if str(exc)!='external control transfer ffffdb1b': raise
    else: raise ValueError('cold startup should halt at window API')
    regs=v.regs()
    assert regs['PR']==0x101c108 and regs['r5']==0
    window=read(regs['r4'],64).decode('utf-16le').split('\x00')[0]
    assert window=='HMIBrowserFrameWindow' and not u(0x10d8e0c) and not u(0x10d8e18)
    return dict(scope='stock_cold_startup_and_static_imports_only',window=window,steps=v.steps,
                missing_runtime_transfer='0xffffdb1b',gfx_polyline='0x13759c0',
                symbols={k:{s:f for s,f in a.items() if s in {'DDPolylineHQ','DirectDrawCreate'}} for k,a in imports.items()},
                native_render_call=False, release='NO_GO')

if __name__=='__main__':
    print(json.dumps(run(Path(sys.argv[1]),Path(sys.argv[2])),sort_keys=True))
