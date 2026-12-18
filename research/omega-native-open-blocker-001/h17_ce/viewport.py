"""Original closed-rectangle gate using one pinned author MP0 parcel; no provider."""
import hashlib,json,struct,sys
from pathlib import Path

def run(stock, vm_dir, mp0):
    def sha(x): return hashlib.sha256(x).hexdigest()
    text=(stock/'section_0.bin').read_bytes()
    data=(stock/'section_2.bin').read_bytes()
    mp=mp0.read_bytes()
    if (sha(text),sha(data),sha(mp),sha((vm_dir/'s4_field_291.py').read_bytes()))!=(
      '91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9',
      'f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3',
      'baf288f76fb7bdcd5da2cd74ac018c1786261e8414c75b3e00301d7a04e2e688',
      '9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'):
        raise ValueError('input revision')
    meta=json.loads((stock/'module.json').read_bytes())['sections'][2]
    if meta['runtime_va']-0x2000000!=0x10d7000 or meta['virtual_size']!=497977:
        raise ValueError('cold .data metadata')
    sys.path.insert(0,str(vm_dir.resolve()))
    from s4_field_291 import VM
    data=data.ljust(497977,b'\0')
    class Cold(VM):
        def read(self,a,n):
            if 0x10d7000<=a<=0x10d7000+len(data)-n:
                k=a-0x10d7000
                return data[k:k+n]
            return super().read(a,n)
    c,link,table=0x16000000,0x16100000,0x16200000
    parcel=40
    bbox=struct.unpack_from('<4i',mp,114+24*parcel)
    e,n=bbox[2:]
    res=[]
    for name,view,expected in [('exact',bbox,-1),('corner',(e,n,e+1,n+1),-1),
                               ('disjoint',(e+1,n+1,e+2,n+2),0)]:
        def setup(v):
            v.put(c,b'\0'*0x34)
            v.put(c+0x10,struct.pack('<4i',*view))
            v.put(c+0x30,struct.pack('<I',link))
            v.put(link,struct.pack('<I',table))
            v.put(table+16*parcel,struct.pack('<4i',*bbox))
        v=Cold(text);v.base=0xfd1000
        v.run(b'',entry=0x101ff5c,allowed=(0x101ff5c,0x1020018),
              abi={'r4':parcel,'r5':c},setup=setup,budget=300)
        r=v.regs()['r0']
        if r!=expected&0xffffffff: raise ValueError('unexpected rectangle gate')
        res.append(dict(control=name,view=view,result=expected,steps=v.steps))
    return dict(control_key='0x00028012',parcel=parcel,bbox=bbox,controls=res,
                live_provider=False,author_version_hex=mp[64:80].hex())

if __name__=='__main__':
    print(json.dumps(run(*(Path(x) for x in sys.argv[1:])),sort_keys=True))
