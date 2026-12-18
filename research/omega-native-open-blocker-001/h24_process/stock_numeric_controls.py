"""Isolated-stock numeric width and seven-bin mirror controls; no resources written."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
from wire_audit import payload,exact_bases,numeric,PINS
from native_address import vm_factory, table, parcel, normalize, decode

def run(mods,vm,mp0):
    raw=mp0.read_bytes()
    assert sha256(raw).hexdigest()==PINS[mp0.name]
    new,node,out,_=vm_factory(mods,vm)
    widths={}
    for sect,h,d,s in (
        (8,1000,-512,(2,3)),(8,1000,511,(3,2)),(8,1000,0,(0,1)),
        (8,262143,0,(0,3)),(9,1000,-513,(2,3)),(9,1000,512,(2,3)),
        (9,262144,10,(2,3)),(9,200000,-131072,(2,3)),(9,200000,131071,(1,3))):
        # x metadata is an in-memory numeric-test carrier only; no file emission.
        b=payload(s,h,d,sect); w=bytes(7)+b
        n,_=normalize(new,node,out,sect,w,1)
        result=decode(new,node,out,sect,n,w)
        sels,ends,base,delta=numeric(int.from_bytes(b,'little'),sect)
        widths[f'S{sect}/{h}/{d}/{s}']={
          'stock_match':True,'base_aliases':len(exact_bases(sels,ends,sect)),
          'exact_S8_feasible':bool(exact_bases(sels,ends,8)),
          'reversal_exact_same_width':bool(exact_bases(sels,tuple((y,x) for x,y in ends),sect)),
          'result':result}
    ctext=(mods/'coredll.dll'/'section_0.bin').read_bytes()
    assert sha256(ctext).hexdigest()=='9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f'
    proto=new()
    class QuantVM(type(proto)):
        def read(self,a,n):
            p=a-0x1fa1000
            if 0<=p<=len(ctext)-n:return ctext[p:p+n]
            return super().read(a,n)
    def quantize(a,b,q):
        v=QuantVM(proto.rom);v.base=proto.base
        v.run(b'',entry=0x101ec84,stop_at=0x101ecea,
              allowed=(0x101ec84,0x101ece8),
              allowed_extra=((0x10b3bcc,0x10b3bd2),(0x1fbd98c,0x1fbdcec)),
              abi=dict(r8=b-a,r9=a,r11=q,r12=out),budget=300,output_size=4)
        return struct.unpack('<I',v.read(out,4))[0],v.steps
    ties={}
    n=struct.unpack_from('<I',raw,86)[0]
    for p in range(n):
        page=parcel(raw,p)
        for sect,wid in ((8,11),(9,13)):
            x,_=table(page,sect)
            if str(sect) in ties:continue
            found=False
            for i in range(0,len(x),wid):
                w=x[i:i+wid]
                s,ends,_,d=numeric(int.from_bytes(w[7:],'little'),sect)
                if not d:continue
                for sidx,(selector,(a,b)) in enumerate(zip(s,ends)):
                    if selector==3:continue
                    for k in (1,3,5,7,9,11):
                        quo,rem=divmod(d*k,12); q=a+quo
                        if rem or q<=0 or (selector<2 and selector!=(q&1)):continue
                        norm,_=normalize(new,node,out,sect,w,1)
                        decode(new,node,out,sect,norm,w)
                        f,s1=quantize(a,b,q);r,s2=quantize(b,a,q)
                        ties[str(sect)]=dict(parcel=p,row=i//wid,slot=sidx,selector=selector,ratio=f'{k}/12',
                            native_classes=[f,r],class_sum=f+r,steps=[s1,s2],original_row_sha256=sha256(w).hexdigest())
                        found=True
                        break
                    if found:break
                if found:break
        if len(ties)==2:break
    cases={}
    for i in (0,1,2,3,4,5):
        a,b=100,112; q=101+2*i
        f,fs=quantize(a,b,q);r,rs=quantize(b,a,q)
        cases[f'{2*i+1}/12']=[f,r,f+r,fs,rs]
    return dict(scope='isolated unmodified numeric leaves; no edge, side, row or destination admitted',
                width_boundaries=widths,authentic_ranges_evaluated_in_both_directions=ties,synthetic_mirror_ties=cases)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('rom_modules','vm_file','stock_mp0'):p.add_argument(arg,type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.rom_modules,a.vm_file,a.stock_mp0),sort_keys=True,indent=2))

