"""Stock one-parcel chooser on the genuine collector output; no live DB."""
import json,struct,sys
from pathlib import Path
from native_address import vm_factory,pin,MP0_SHA,parcel,table,normalize,collect

def run(mods,vp,db):
    f,node,out,stack=vm_factory(mods,vp)
    raw=parcel(pin(db/'BNLZ.MP0',MP0_SHA),5527)
    prior=None
    for sect in (7,8):
        wire,n=table(raw,sect)
        norm,_=normalize(f,node,out,sect,wire,n)
        _,prior=collect(f,node,out,stack,5527,357959,sect,norm,wire,n,initial=prior)

    def select(buf):
        vm=f();n=len(buf)//52
        assert n and 52*n==len(buf)
        def setup(v):
            v.put(out,struct.pack('<IIII',0,999999,0,0xFEC0FFEE))
            v.put(stack+0x14,struct.pack('<II',node,n));v.put(stack+0x50,struct.pack('<I',out+12))
        result,_=vm.run(buf,entry=0x101ea56,stop_at=0x101eb94,allowed=(0x101ea56,0x101eb92),
                        setup=setup,output_size=16,budget=1800,
                        abi=dict(r8=125,r11=out+8,r12=out+4,r13=out))
        assert struct.unpack_from('<I',result)[0]==1
        key=struct.unpack_from('<I',result,12)[0]
        return dict(key=f'0x{key:08x}',S5=key&4095,steps=vm.steps)

    b=prior[0]; orig=select(b)
    rev=select(b''.join(b[i:i+52] for i in range(len(b)-52,-1,-52)))
    assert len(b)//52==24 and (orig['S5'],rev['S5'])==(335,345)
    return dict(scope='one original parcel; original stock collector output vs reversed decoded buffer only',
                stage='before native cleanup; no SetDestination/physical observation',
                parcel=5527, owner_RD=357959, query=125, normalized_candidates=24,
                native_order=orig,reversed_caller_test=rev,release='NO_GO')
if __name__=='__main__':
    print(json.dumps(run(*(Path(p) for p in sys.argv[1:])),indent=2,sort_keys=True))
