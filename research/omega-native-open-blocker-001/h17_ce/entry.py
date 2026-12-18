"""Original SH-4 ROM-entry slice. Stop before any modeled hardware access."""
import hashlib,json,struct,sys
from pathlib import Path

def run(decoded, vm_dir):
    def sha(x): return hashlib.sha256(x).hexdigest()
    image=(decoded/'addressed_image.bin').read_bytes()
    meta=(decoded/'address_map.json').read_bytes()
    vm=vm_dir/'s4_field_291.py'
    if (sha(image),sha(meta),sha(vm.read_bytes()))!=(
       'ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906',
       'e73f879b00b8ec4e042163075df0bc0c4304c32b28815e67b2f99ba775d28738',
       '9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'):
        raise ValueError('input revision')
    m=json.loads(meta)
    base=m['base']
    if base!=0x8c1f0000: raise ValueError('unexpected ROM mapping')
    sys.path.insert(0,str(vm_dir.resolve()))
    from s4_field_291 import VM
    class Boundary(Exception): pass
    results=[]
    for alias in (False,True):
        pcs=[]
        class Cold(VM):
            def read(self,a,n):
                if n==2 and self.pc==a: pcs.append(a)
                x=a-0x20000000 if alias and 0xa0000000<=a<0xc0000000 else a
                if base<=x and x+n<=m['end']:
                    if any(not r['present'] and x<r['end'] and x+n>r['start'] for r in m['regions']):
                        raise Boundary('unmapped ROM hole')
                    return image[x-base:x-base+n]
                return super().read(a,n)
            def put(self,a,data):
                if a>=0xe0000000:
                    raise Boundary(f'mmio_store_stopped_0x{a:08x}_{len(data)}B_{data.hex()}')
                return super().put(a,data)
        v=Cold(b'')
        try:
            v.run(b'',entry=base,allowed=(base,base+0x3da8),
                  allowed_extra=((base+0x20003d54,base+0x20003da8),) if alias else (),
                  budget=48)
        except (ValueError,Boundary) as e: stop=str(e)
        else: raise ValueError('unexpected completed startup')
        if 0x8c1f3d44 not in pcs or alias!=(0xac1f3d54 in pcs):
            raise ValueError('unexpected SH boot prefix')
        results.append(dict(alias_mapped=alias,stop=stop,pc=hex(v.pc),steps=v.steps,trace=list(map(hex,pcs))))
    return dict(probes=results, scope='rom_entry_not_hardware_reset_or_kernel_boot')

if __name__=='__main__':
    print(json.dumps(run(*(Path(x) for x in sys.argv[1:])),sort_keys=True))
