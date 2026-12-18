"""Native endpoint duplicate mask and string order. No IOF/IL emission."""
import json,struct,sys
from pathlib import Path
from ncdr_mac.zip1 import read_index,iter_decoded_blocks
sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'h23_process'))
from native_address import vm_factory,pin,parcel,MP0_SHA

def logical(p):
    with p.open('rb') as f:
        return b''.join(b for _,b in iter_decoded_blocks(f,read_index(f,max_file_bytes=256<<20),page_profile='native_equal_size_stored'))

def run(mods,vm,db):
    f,node,out,stack=vm_factory(mods,vm)
    raw=parcel(pin(db/'BNLZ.MP0',MP0_SHA),5527)
    s5,n=struct.unpack_from('<HH',raw,20)
    def ends(i):
        flags,=struct.unpack_from('<H',raw,s5+14*i)
        a,b=struct.unpack_from('<HH',raw,s5+14*i+6)
        assert i<n and not flags&0x3000
        return [(5527<<12)|x for x in (a,b)]
    pairs=[]
    for i,j,mask in ((1,2,0),(1,240,1),(240,1,2)):
        a,b=ends(i);c,d=ends(j)
        v=f();v.run(b'\0'*20+struct.pack('<II',c,d),entry=0x1002dac,
            abi={'r8':node,'r9':a,'r10':b,'r11':0},allowed=(0x1002dac,0x1002dca),
            stop_at=0x1002dcc,budget=100)
        assert v.regs()['r0']==mask
        pairs.append(dict(current=i,next=j,mask=mask,steps=v.steps))
    text=pin(mods/'coredll.dll'/'section_0.bin','9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f')
    base=type(f())
    class Native(base):
        def read(self,a,n):
            if 0x1fa1000<=a<=0x1fa1000+len(text)-n:
                return text[a-0x1fa1000:a-0x1fa1000+n]
            return super().read(a,n)
    rd=db/'BNLZ.IOF'; pin(rd,'2b1bfde85afd2140071e0802c47538e3aa1551a161cca444d8e9d79fa8efcd1b')
    il=db/'BNLZ.IL'; ix,data=logical(rd),logical(il)
    def labels(p,k):
        r=[]
        for _ in range(k):
            assert p+11<len(data)
            end=data.index(0,p+11)
            ident,=struct.unpack_from('<I',data,p)
            r.append((ident,data[p+11:end]));p=end+1
        return r
    rows=labels(*struct.unpack_from('<IH',ix,94+6*43189))
    a,b=rows[1][1],rows[2][1]
    def comp(a,b):
        ref=f();v=Native(ref.rom);v.base=ref.base
        def setup(v):
            v.put(node+7,a+b'\0');v.put(0x16000007,b+b'\0')
        v.run(b'\0'*8,entry=0x100274c,abi={'r4':node,'r5':0x16000000},setup=setup,
              allowed=(0x100274c,0x100275e),allowed_extra=((0x1020f7c,0x1020fd0),(0x10b3cf8,0x10b3cfe),(0x1fccf44,0x1fccf62)),budget=2500)
        return struct.unpack('<i',struct.pack('<I',v.regs()['r0']))[0]
    result=[comp(a,b),comp(b,a)]
    assert a>b and result==[-23,23]
    v=f();tab=v.read(0x10d8e68,256).split(b'\0',1)[0];ranks={c:k for k,c in enumerate(tab)}
    explicit,diff=0,0
    for ptr,k in struct.iter_unpack('<IH',ix[94:]):
        if not ptr:continue
        names=[s for _,s in labels(ptr,k)]
        assert names==sorted(set(names),key=lambda s:tuple(ranks[c] for c in s))
        explicit+=1;diff+=names!=sorted(names)
    assert (explicit,diff)==(74769,2779)
    return dict(adjacent_head_masks=pairs,explicit_BNL_lists=explicit,raw_byte_order_changes=diff,
                native_nonascii_case=dict(owner=43189,target=[rows[1][0],rows[2][0]],signed_forward_reverse=result),
                scope='original local endpoint mask and label comparator; genuine file/provider and implicit global list not executed',release='NO_GO')
if __name__=='__main__':
    print(json.dumps(run(*(Path(s) for s in sys.argv[1:])),indent=2,sort_keys=True))
