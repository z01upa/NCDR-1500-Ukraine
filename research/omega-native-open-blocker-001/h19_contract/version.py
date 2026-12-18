"""Isolated stock format-family predicate; never writes a map or header."""
import hashlib,json,struct,sys
from pathlib import Path
PINS=[
 ('NavigationRem.dll',0,0xfd1000,0,'91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9'),
 ('NavigationRem.dll',1,0x10b4000,0,'87de7ed999f8a2daa6b453095e388db9296d6714050f3d2abb304caf70df8751'),
 ('NavigationRem.dll',2,0x10d7000,497977,'f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3'),
 ('coredll.dll',0,0x1fa1000,0,'9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f'),
 ('coredll.dll',1,0x1fe1000,420,'9402bb655bc3b7331a00f1219ef647565bbe517c74aa0e41026885785867d1cd'),
]
def run(root, vm_dir):
    sha=lambda b:hashlib.sha256(b).hexdigest()
    if sha((vm_dir/'s4_field_291.py').read_bytes())!='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8':raise ValueError('interpreter revision')
    sys.path.insert(0,str(vm_dir.resolve()))
    from s4_field_291 import VM
    b={}
    for mod,i,base,n,pin in PINS:
        s=(root/mod/f'section_{i}.bin').read_bytes()
        if sha(s)!=pin:raise ValueError('OEM revision')
        b[base]=s.ljust(n,b'\0')
    class Stock(VM):
        def read(self,a,n):
            for addr,data in b.items():
                if addr<=a<=addr+len(data)-n:return data[a-addr:a-addr+n]
            return super().read(a,n)
    def new():
        v=Stock(b[0xfd1000]);v.base=0xfd1000;return v
    t,out,ref=0x17100000,0x17100040,0x17100100
    nav=(0x1017934,0x1017a0e)
    extra=((0x1fa1000,0x1fe0000),(0xff88a4,0xff88a8))
    v=new()
    v.run(b'',entry=0x10179f0,allowed=nav,allowed_extra=extra,
          abi={'r4':ref},setup=lambda x:x.put(ref,bytes(16)),budget=2000)
    family=v.read(ref,5)
    if family!=b'4.4.\0':raise ValueError('unexpected family')
    cases={}
    for word in ('4.4.0','4.4.3','4.4.99','4.4.X','4.4.','4.4','4.04.3','4.5.3','5.4.3',''):
        def setup(m):
            m.put(t,word.encode().ljust(16,b'\0'))
            m.put(ref,family)
            m.put(out,b'\x55'*4)
        q=new()
        q.run(b'',entry=0x101796c,allowed=nav,allowed_extra=extra,
              abi={'r4':t,'r5':ref,'r6':out},setup=setup,budget=2000)
        status=struct.unpack('<i',struct.pack('<I',q.regs()['r0']))[0]
        result=struct.unpack('<I',q.read(out,4))[0]
        cases[word]={'status':status,'comparison':None if result==0x55555555 else result!=0}
    return dict(family=family.decode().rstrip('\0'),cases=cases,
                scope='stock_field_predicate_only_no_format_or_provider_acceptance')

if __name__=='__main__':print(json.dumps(run(*(Path(p) for p in sys.argv[1:])),sort_keys=True))
