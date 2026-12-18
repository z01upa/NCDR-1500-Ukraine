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
    new,node,out,stack=vm_factory(mods,vm)
    def offset(k,length):
        assert 2<=k<=6
        v=new()
        v.run(b'',entry=0xffee0c,stop_at=0xffee66,allowed=(0xffee0c,0xffee64),
              abi={'r4':k},setup=lambda q:q.put(stack+0x28,struct.pack('<I',length)),budget=80)
        y=v.regs()['r4']; assert y==(k-1)*length//6
        return y,v.steps
    def stock_edge_length(page,idx):
        o,n,e=struct.unpack_from('<HHH',page,20); assert o+14*n==e and idx<n
        w=page[o+14*idx:o+14*(idx+1)]
        v=new()
        edge,_=v.run(w,entry=0x104d8a0,allowed=(0x104d8a0,0x104d97a),
                     abi={'r4':out,'r5':1,'r6':node},budget=400,output_size=16)
        length=struct.unpack_from('<I',edge,12)[0]
        assert length==struct.unpack_from('<I',w,10)[0]>0
        return length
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
                        if 2<=f<=6 and 2<=r<=6:
                            length=stock_edge_length(page,struct.unpack_from('<H',w)[0])
                            of,ofs=offset(f,length);ore,ores=offset(r,length)
                            ties[str(sect)].update(native_S5_length=length,native_offsets=[of,ore],
                                offset_excess_word=of+ore-length,offset_steps=[ofs,ores])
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
    # Even at complementing classes, truncation can make the two offsets sum to length-1.
    complementary=[]
    for edge_length in range(60,66):
        for a,b,q in ((100,112,102),(100,112,104),(100,112,106),(100,112,108),(100,112,110)):
            f,_=quantize(a,b,q);r,_=quantize(b,a,q); assert f+r==8
            d1,_=offset(f,edge_length);d2,_=offset(r,edge_length)
            assert d1+d2-edge_length in (0,-1)
            complementary.append([edge_length,f,r,d1,d2,d1+d2-edge_length])
    return dict(complementary_class_offsets_probe=complementary,scope='isolated unmodified numeric leaves; no edge, side, row or destination admitted',
                width_boundaries=widths,authentic_ranges_evaluated_in_both_directions=ties,synthetic_mirror_ties=cases)

def narrow_control(mods,vm,paths):
    """Feed narrowable original S9 numeric states to both leaves (no media writes)."""
    new,node,out,_=vm_factory(mods,vm)
    results={}
    for mp0 in paths:
        raw=mp0.read_bytes()
        assert sha256(raw).hexdigest()==PINS[mp0.name]
        rows=[]
        n=struct.unpack_from('<I',raw,86)[0]
        for p in range(n):
            page=parcel(raw,p)
            x,_=table(page,9)
            if not x:continue
            s7,_=table(page,7)
            s8,_=table(page,8)
            for i in range(0,len(x),13):
                w=x[i:i+13]
                sels,ends,base,d=numeric(int.from_bytes(w[7:],'little'),9)
                fits=exact_bases(sels,ends,8)
                if not fits:continue
                v9,_=normalize(new,node,out,9,w,1)
                old=decode(new,node,out,9,v9,w)
                trials=[]
                for h,delta in fits:
                    # Same association bytes in caller buffer; leave the original file alone.
                    narrow=w[:7]+payload(sels,h,delta,8)
                    v8,_=normalize(new,node,out,8,narrow,1)
                    got=decode(new,node,out,8,v8,narrow)
                    assert got['selectors']==old['selectors'] and got['ranges']==old['ranges']
                    trials.append(got['steps'])
                same7=sum(1 for j in range(0,len(s7),7) if w[:7]==s7[j:j+7])
                same8=[numeric(int.from_bytes(s8[j+7:j+11],'little'),8)[:2]
                       for j in range(0,len(s8),11) if w[:7]==s8[j:j+7]]
                same9=sum(1 for j in range(0,len(x),13) if w[:7]==x[j:j+7] and j!=i)
                rows.append(dict(parcel=p,row=i//13,same_association_S7_rows=same7,
                      same_association_S8_rows=len(same8),same_association_and_numeric_S8_rows=same8.count((sels,ends)),
                      other_S9_rows_same_association=same9,original_row_sha256=old['row_sha256'],
                      S9_steps=old['steps'],S8_numeric_anchor_count=len(fits),S8_steps=trials))
        results[mp0.name]=rows
    return results

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('rom_modules','vm_file','stock_mp0'):p.add_argument(arg,type=Path)
    p.add_argument('--narrow',nargs='+',type=Path)
    a=p.parse_args()
    d=run(a.rom_modules,a.vm_file,a.stock_mp0)
    if a.narrow:d['S9_narrow_numeric_equivalence_not_packing']=narrow_control(a.rom_modules,a.vm_file,a.narrow)
    print(json.dumps(d,sort_keys=True,indent=2))

