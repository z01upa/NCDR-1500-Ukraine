"""Execute stock MP0 catalog and fixed Huffman-table leaves without CE."""
import hashlib,json,struct,sys
from pathlib import Path

def run(root,vm_dir,author,original):
    sha=lambda b:hashlib.sha256(b).hexdigest()
    def verify(p,h):
        blob=p.read_bytes()
        return blob if sha(blob)==h else None
    text=verify(root/'NavigationRem.dll'/'section_0.bin','91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9')
    data=verify(root/'NavigationRem.dll'/'section_2.bin','f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3')
    if text is None or data is None or not verify(vm_dir/'s4_field_291.py','9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'):
        raise ValueError('revision mismatch')
    sys.path.insert(0,str(vm_dir.resolve()))
    from s4_field_291 import VM,OUT,NODE,STACK
    cold=data.ljust(497977,b'\0')
    class Cold(VM):
        def read(self,a,n):
            if 0x10d7000<=a<=0x10d7000+len(cold)-n:
                k=a-0x10d7000
                return cold[k:k+n]
            return super().read(a,n)
    def new():
        v=Cold(text);v.base=0xfd1000;return v
    v=new()
    r,_=v.run(b'',entry=0x10ad9f0,abi={f'r{i+4}':OUT+4*i for i in range(4)},
              allowed=(0x10ad9f0,0x10ada06),output_size=16)
    widths=struct.unpack('<4I',r)
    assert widths==(9,5,0x10dac70,0x10dbc70) and v.regs()['r0']==0
    def row(base,i):return struct.unpack('<BBHI',v.read(base+8*i,8))
    def reverse(x,w):return int(f'{x:0{w}b}'[::-1],2)
    lengths=[8]*144+[9]*112+[7]*24+[8]*8
    counters={7:0,8:48,9:400}
    bases=[3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258]
    extras=[0]*8+[x for x in range(1,6) for j in range(4)]+[0]
    visited=set()
    for sym,w in enumerate(lengths):
        index=reverse(counters[w],w); counters[w]+=1
        for j in range(index,512,1<<w):
            op,bits,_,base=row(widths[2],j)
            if bits!=w or j in visited:raise ValueError('literal/length layout')
            visited.add(j)
            if sym<256:assert (op,base)==(0,sym)
            elif sym==256:assert (op,base)==(96,256)
            elif sym<=285:assert (op,base)==(80+extras[sym-257],bases[sym-257])
            else:assert op==192
    assert len(visited)==512
    for sym in range(32):
        op,bits,_,base=row(widths[3],reverse(sym,5))
        assert bits==5
        if sym<4:assert (op,base)==(80,sym+1)
        elif sym<30:
            e=sym//2-1
            assert (op,base)==(80+e,((2+(sym&1))<<e)+1)
        else:assert op==192
    result=dict(fixed_tables=dict(native_steps=v.steps,literal_length=512,distance=32,
                                  widths=list(widths[:2]),stream_executed=False))
    rows=[]
    for label,p,pin,indices in [
      ('author',author,'baf288f76fb7bdcd5da2cd74ac018c1786261e8414c75b3e00301d7a04e2e688',(39,40,41)),
      ('BeNeLux',original,'5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a',(1704,1705,1706))]:
        blob=verify(p,pin)
        if blob is None:raise ValueError('map revision')
        for i in indices:
            begin=114+i*24+16
            wire=blob[begin:begin+8]
            v=new()
            decoded,_=v.run(wire,entry=0x104d640,abi={'r4':OUT,'r5':NODE},
                            allowed=(0x104d640,0x104d6b0),output_size=8)
            assert decoded==wire
            offset,logical,stored=struct.unpack('<IHH',decoded)
            rows.append(dict(source=label,parcel=i,span=[offset,logical,stored],steps=v.steps))
            if label=='author' and i==40:
                v=new()
                v.run(b'',entry=0x101e290,allowed=(0x101e290,0x101e466),abi={'r4':0,'r5':32,'r6':OUT,'r7':stored},
                      setup=lambda m:m.put(STACK+0x10,struct.pack('<II',logical,offset)),budget=180)
                assert v.regs()['r0']==0xffffffff and v.read(0x1150604,4)==bytes(4)
                result['cold_read']=dict(result=-1,steps=v.steps,provider=False)
    result['catalog_rows']=rows
    return result

if __name__=='__main__':print(json.dumps(run(*(Path(p) for p in sys.argv[1:])),sort_keys=True))
