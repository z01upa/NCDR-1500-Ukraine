"""Test original independently collected parcel chunks in both orders, not the provider."""
from pathlib import Path
import hashlib,json,struct,sys

sys.path.insert(0,str(Path(__file__).resolve().parent.parent/'h23_process'))
from native_address import vm_factory,pin,MP0_SHA,RD_SHA,parcel,table,normalize,collect

def run(mods,vm_path,db):
    f,node,out,stack=vm_factory(mods,vm_path)
    mp=pin(db/'BNLZ.MP0',MP0_SHA)
    rd=pin(db/'BNL.RD',RD_SHA)
    def records(p,owner,prefix=None):
        raw=parcel(mp,p); sec9,_=table(raw,9)
        assert not any(int.from_bytes(sec9[i+3:i+7],'little')==owner for i in range(0,len(sec9),13))
        for s in (7,8):
            w,n=table(raw,s)
            if n:
                norm,_=normalize(f,node,out,s,w,n)
                _,prefix=collect(f,node,out,stack,p,owner,s,norm,w,n,initial=prefix)
        assert prefix is not None and len(prefix[0])%52==0
        return prefix
    def choose(b,q):
        n=len(b)//52; assert n and n*52==len(b)
        def setup(v):
            v.put(out,struct.pack('<IIII',0,999999,0,0xFEC0FFEE))
            v.put(stack+0x14,struct.pack('<II',node,n));v.put(stack+0x50,struct.pack('<I',out+12))
        v=f()
        result,_=v.run(b,entry=0x101ea56,stop_at=0x101eb94,allowed=(0x101ea56,0x101eb92),
            setup=setup,output_size=16,budget=6000,abi=dict(r8=q,r11=out+8,r12=out+4,r13=out))
        ok,_,_,key=struct.unpack('<4I',result)
        assert ok==1
        return dict(parcel=key>>12,local_S5=key&4095,steps=v.steps)
    rows=[]
    for owner,q,ps,want in [(67039,12,(140,1130),(298,264)),(75426,8,(578,1158),(334,341))]:
        chunks=tuple(records(p,owner)[0] for p in ps)
        fp=records(ps[1], owner, records(ps[0],owner))[0]
        rp=records(ps[0], owner, records(ps[1],owner))[0]
        assert fp==b"".join(chunks) and rp==b"".join(reversed(chunks))
        orig=choose(fp,q); rev=choose(rp,q)
        assert (orig['parcel'],rev['parcel'])==ps and (orig['local_S5'],rev['local_S5'])==want
        endpoint_flags=[]
        for parcel_no,s5 in zip(ps,want,strict=True):
            raw=parcel(mp,parcel_no)
            start,n=struct.unpack_from('<HH',raw,20)
            assert 0<=s5<n
            flags=struct.unpack_from('<H',raw,start+14*s5)[0]
            assert not flags&0x3000, 'expected two local ends on both selected records'
            endpoint_flags.append({'foreign_from':False,'foreign_to':False})
        rows.append(dict(carried_native_buffer_matches_independent_concat=True,forward_buffer_sha256=hashlib.sha256(fp).hexdigest(),reverse_buffer_sha256=hashlib.sha256(rp).hexdigest(),selected_endpoint_flags=endpoint_flags,rd_owner=owner,rd_wire_sha256=hashlib.sha256(rd[94+60*owner:154+60*owner]).hexdigest(),
            query=q,parcel_chunk_candidates=[len(x)//52 for x in chunks],
            first_parcel_first=orig,second_parcel_first=rev))
    return dict(scope='untouched collectors and chooser; actual stock accumulator carried between caller-controlled parcel invocations, comparison with independent concatenation; no OEM iterator',
                stock_live_provider=False,mp0_sha256=MP0_SHA,rd_sha256=RD_SHA,cases=rows)
if __name__=='__main__':
    print(json.dumps(run(*(Path(x) for x in sys.argv[1:])),sort_keys=True,indent=2))
