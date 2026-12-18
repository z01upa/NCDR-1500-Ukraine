"""Read-only S7/S8/S9 numeric-width and reversal audit. No region writer."""
import argparse
from collections import Counter
from hashlib import sha256, file_digest
import json, struct, zlib
from pathlib import Path

PINS={
 'BNLZ.MP0':'5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a',
 'CEZ.MP0':'a5ec5f9b24f1dc647bc199bd08d8d0ada75623a26ce367aeb406d718a4fe9736',
 'SCZ.MP0':'d80baf4f2227bd06d87f8815370b14f01562aa8e3bf491aa6db99cd0bfb4c97a',
 'EUZ.MP0':'73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e'
}
WIDTHS={7:7,8:11,9:13}
DIMS={8:(18,10),9:(26,18)}
PAIR=struct.Struct('<HBI')
N8=struct.Struct('<HBII')
N9=struct.Struct('<HBIIH')

def need(ok,what):
    if not ok: raise ValueError(what)

def numeric(v,sect):
    c=v&255; sel=(c>>2&3,c&3)
    lowhi=v>>16&65535
    if sect==8:
        base=(c>>4&3)*65536+lowhi
        u=(c>>6)*256+(v>>8&255)
    else:
        base=(c>>4&3)*16777216+(v>>8&255)*65536+lowhi
        u=(c>>6)*65536+(v>>32&65535)
    bits=DIMS[sect][1]
    delta=u-(1<<bits) if u&(1<<(bits-1)) else u
    ends=tuple((0,0) if s==3 else
               (a,a+delta) for s in sel
               for a in (base+int(s in (0,1) and s!=(base&1)),))
    return sel,ends,base,delta

def exact_bases(sels,ends,sect):
    """Only exact NUMERIC-payload solutions, no edge/side/provenance inference."""
    ab,db=DIMS[sect]; candidates=None; delta=None
    for s,(a,b) in zip(sels,ends,strict=True):
        if s==3:
            if a or b:return ()
            continue
        if s in (0,1) and (a&1)!=s:return ()
        if delta is None:delta=b-a
        if delta!=b-a:return ()
        options={a} if s==2 else {a-1,a}
        candidates=options if candidates is None else candidates&options
    if delta is None:return None # both inactive; underdetermined, not authored here
    if not -(1<<(db-1))<=delta<(1<<(db-1)):return ()
    return tuple((base,delta) for base in sorted(candidates) if 0<=base<(1<<ab))

def payload(sels,base,delta,sect):
    """Invert only numerical bytes in an isolated in-memory test."""
    ab,db=DIMS[sect]
    need(0<=base<(1<<ab) and -(1<<(db-1))<=delta<(1<<(db-1)),'numeric extent')
    v=delta&((1<<db)-1)
    c=(sels[0]<<2)|sels[1]|((base>>(ab-2))<<4)|((v>>(db-2))<<6)
    x=bytes((c, v&255 if sect==8 else (base>>16)&255))+struct.pack('<H',base&65535)
    return x if sect==8 else x+struct.pack('<H',v&65535)

def audit(path):
    with path.open('rb') as f:
        dig=file_digest(f,'sha256').hexdigest()
        need(PINS.get(path.name)==dig,'unknown original MP0')
        f.seek(0); h=f.read(114); n=struct.unpack_from('<I',h,86)[0]
        need(h.startswith(b'(*$SIEMENS&^)') and n>0,'MP0 header')
        rows=list(struct.iter_unpack('<4iIHH',f.read(n*24)))
        modes=Counter(); nums={8:Counter(),9:Counter()}; cross=Counter(); geom_copies=Counter()
        tie={}; s9narrow=None
        for p,(*_,pos,size,stored) in enumerate(rows):
            f.seek(pos); b=f.read(stored)
            need(len(b)==stored,'parcel extent')
            if size!=stored:
                dz=zlib.decompressobj(); b=dz.decompress(b,size+1)
                need(dz.eof and not dz.unused_data and not dz.unconsumed_tail,'parcel stream')
            need(len(b)==size,'unpacked extent')
            off,ns=zip(*(struct.unpack_from('<HH',b,4*i) for i in range(11)))
            mode={}
            for sect,sz in WIDTHS.items():
                a,e=off[sect:sect+2]
                need(46<=a<=e<=size and e-a==sz*ns[sect],'address table extent')
                fmt={7:PAIR,8:N8,9:N9}[sect]
                modes[str(sect)]+=ns[sect]
                for i,(edge,tag,rd,*fields) in enumerate(fmt.iter_unpack(b[a:e])):
                    need(edge<ns[5],'edge outside address parcel')
                    k=(edge<<32)|rd
                    mask=1<<(sect-7); mode[k]=mode.get(k,0)|mask
                    if sect==7:continue
                    v=fields[0] if sect==8 else fields[0]|fields[1]<<32
                    nums[sect][v]+=1
                    if sect==9 and s9narrow is None:
                        ss,ends,_,_=numeric(v,sect)
                        options=exact_bases(ss,ends,8)
                        if options:s9narrow=(p,i,*options[0])
                    if len(tie)<2:
                        ss,ends,_,d=numeric(v,sect)
                        if not d or str(sect) in tie:continue
                        for j,(s,(x,y)) in enumerate(zip(ss,ends)):
                            if s==3:continue
                            for k in (1,3,5,7,9,11):
                                quo,rem=divmod(d*k,12); q=x+quo
                                if rem==0 and q>0 and (s==2 or (q&1)==s):
                                    tie[str(sect)]=dict(parcel=p,row=i,side=j,numerator=k,denominator=12)
                                    break
                            if str(sect) in tie:break
            cross.update(mode.values())
        nc={}
        for sect,num in nums.items():
            selected=Counter()
            for v,c in num.items():
                ss,ends,base,d=numeric(v,sect)
                options=exact_bases(ss,ends,sect)
                need(options is None or (base,d) in options,'numeric inverse lost original')
                need(payload(ss,base,d,sect)==v.to_bytes(WIDTHS[sect]-7,'little'),'byte inverse drift')
                cp=Counter()
                cp['both_inactive' if options is None else 'ambiguous_raw_anchor' if len(options)>1 else 'unique_raw_anchor']+=1
                cp['negative_delta' if d<0 else 'zero_delta' if d==0 else 'positive_delta']+=1
                if options is not None:
                    in8=exact_bases(ss,ends,8); reverse=tuple((y,x) for x,y in ends)
                    if sect==9:
                        cp['can_fit_S8_exact']+=bool(in8)
                        cp['cannot_fit_S8_exact']+=not bool(in8)
                        cp['literal_magnitude_fits_S8']+=base<(1<<18) and -512<=d<512
                    cp['reverse_exact_same_width']+=bool(exact_bases(ss,reverse,sect))
                    cp['reverse_not_exact_same_width']+=not bool(exact_bases(ss,reverse,sect))
                    cp['reverse_not_exact_even_S9']+=not bool(exact_bases(ss,reverse,9))
                    cp['has_fixed_parity_and_odd_delta']+=bool(d&1) and any(s<2 for s in ss)
                    cp['has_two_active_sides']+=all(s<3 for s in ss)
                for k,x in cp.items():selected[k]+=x*c
            nc[str(sect)]={'counts':dict(selected),'distinct_numeric_payloads':len(num)}
    labels={1:'S7',2:'S8',3:'S7+S8',4:'S9',5:'S7+S9',6:'S8+S9',7:'S7+S8+S9'}
    return dict(sha256=dig,parcels=n,rows=dict(modes),distinct_parcel_edge_RD_section_sets={labels[k]:v for k,v in cross.items()},
                exact_numeric_inverse=nc,first_native_half_tie_witness=tie,
                first_S9_to_S8_exact_witness=None if s9narrow is None else dict(parcel=s9narrow[0],row=s9narrow[1]))

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('mp0',nargs='+',type=Path)
    cases={q.name:audit(q) for q in p.parse_args().mp0}
    print(json.dumps(dict(status='NO_GO; no resource admitted or written',originals=cases),sort_keys=True,indent=2))

