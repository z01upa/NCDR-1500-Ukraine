"""Execute unchanged NavigationRem S7/S8/S9 record conversion and range collection offline."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import zlib

MP0_SHA="5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a"
RD_SHA="b29a7781ce0989b3beab49c2801010f83ba0b61b210937b9d911cc57556cc828"
CTY_SHA="c18a135b1ae7c1bca715bd426a01bff2d508bf34e4b961163581b535898e7da7"
VM_SHA="9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"
NAV_META="662590387cb12b227d07088346b95994de05d533ca715f1d5f86f2522f5d2266"
FORMATS={7:(7,8,0x104da1c,0x104da94),8:(11,12,0x104da98,0x104db42),
         9:(13,16,0x104db44,0x104dbe4)}
LEAF=(0x10002e8,0x100044e)
COLLECTORS={7:(0xfffbd8,0xfffc7a),8:(0xfffd20,0xfffe46)}
LOOKUP=(0xfffb78,0xfffba6)

def digest(raw): return sha256(raw).hexdigest()
def pin(path, checksum):
    b=path.read_bytes()
    if digest(b)!=checksum:
        raise ValueError(f"wrong revision: {path.name}")
    return b

def parcel(mp,index):
    n=struct.unpack_from("<I",mp,86)[0]
    if not 0<=index<n: raise ValueError("MP0 ordinal")
    pos,size,stored=struct.unpack_from("<IHH",mp,130+24*index)
    v=mp[pos:pos+stored]
    if len(v)!=stored or (stored==size and not size): raise ValueError("extent")
    if stored!=size:
        d=zlib.decompressobj(); v=d.decompress(v,size+1)
        if not d.eof or d.unused_data or d.unconsumed_tail: raise ValueError("zlib extent")
    if len(v)!=size: raise ValueError("logical extent")
    return v

def table(v,section):
    a,n=struct.unpack_from("<HH",v,section*4)
    e=struct.unpack_from("<H",v,(section+1)*4)[0]
    wire=FORMATS[section][0]
    if a<46 or e>len(v) or e-a!=n*wire: raise ValueError("parcel address table extent")
    return v[a:e],n

def split(row):
    return struct.unpack_from("<HBI",row)

def expected_range(wire,section):
    """Separate host oracle from copied SH-4 bytes; not a writer."""
    if section==7:
        return (3,3),((0,0),(0,0)),None,None
    control=wire[7]; modes=((control>>2)&3,control&3)
    if section==8:
        base=((control>>4)&3)*65536+int.from_bytes(wire[9:11],"little")
        width=10
        d=(control>>6)*256+wire[8]
    elif section==9:
        base=((control>>4)&3)*16777216+int.from_bytes(wire[9:11],"little")+wire[8]*65536
        width=18
        d=(control>>6)*65536+int.from_bytes(wire[11:13],"little")
    else:
        raise ValueError("range section")
    signed=d-(1<<width) if d&(1<<(width-1)) else d
    endpoints=[]
    for mode in modes:
        start=base+int((base%2)!=mode) if mode<2 else base
        endpoints.append((start,start+signed) if mode!=3 else (0,0))
    return modes,tuple(endpoints),base,signed

def ranges(buf):
    q=struct.unpack_from("<4i",buf,4)
    return tuple(buf[:2]),(q[:2],q[2:])

def vm_factory(modules, vm_path):
    pin(vm_path,VM_SHA)
    sys.path.insert(0,str(vm_path.parent))
    from s4_field_291 import VM,NODE,OUT,STACK
    d=modules/"NavigationRem.dll"
    meta=json.loads(pin(d/"module.json",NAV_META))
    sections={}
    for r in meta["sections"]:
        b=pin(d/f"section_{r['index']}.bin",r["sha256"])
        sections[r["runtime_va"]-0x2000000]=b.ljust(r["virtual_size"],b"\0")
    class Cold(VM):
        def read(self,a,n):
            for base,b in sections.items():
                if base<=a<=base+len(b)-n:
                    return b[a-base:a-base+n]
            return super().read(a,n)
    def new():
        v=Cold(sections[0xfd1000]);v.base=0xfd1000;return v
    return new,NODE,OUT,STACK

def normalize(factory,node,out,section,raw,n):
    w,s,a,b=FORMATS[section]
    if not n or len(raw)!=w*n:
        raise ValueError("missing authentic rows")
    vm=factory()
    padding=b"\xc1"*16
    def setup(v):
        v.put(out,b"\xa5"* (s*n)+padding)
    data,_=vm.run(raw,entry=a,abi={"r4":out,"r5":n,"r6":node},
                  allowed=(a,b),budget=70*n+64,output_size=n*s+16,setup=setup)
    expected=b"".join(r[:3]+b"\xa5"+r[3:]+b"\xa5"*(s-w-1)
                      for p in range(0,len(raw),w) for r in (raw[p:p+w],))
    if data!=expected+padding:
        raise ValueError("stock normalizer bytes or bounds differ")
    return data[:-16],vm.steps

def decode(factory,node,out,section,normalized,wire):
    vm=factory()
    reads=[]
    def observe(e):
        if e["kind"]=="READ":
            reads.append(e["addr"]-node)
    got,_=vm.run(normalized,entry=LEAF[0],abi={"r4":node,"r5":section-6,"r6":out},
                 watch=((node,node+len(normalized),"normalized"),),observer=observe,
                 allowed=LEAF,output_size=20,budget=220)
    modes,ends,base,delta=expected_range(wire,section)
    want=[] if section==7 else [8,9,10] if section==8 else [8,9,10,12]
    if ranges(got)!=(modes,ends) or sorted(set(reads))!=want:
        raise ValueError(f"range result or read footprint differs: {section}, {ranges(got)}, {reads}")
    return dict(selectors=modes,ranges=ends,base=base,delta=delta,steps=vm.steps,
                row_sha256=digest(wire),operand_offsets=want)

def collect(factory,node,out,stack,pno,rdid,section,normalized,wire,count,initial=None):
    vm=factory()
    prefix=initial[0] if initial else b""
    existing=initial[1] if initial else {}
    expected=dict(existing)
    start=len(expected)
    max_count=48
    guard=b"\xc1"*16
    def setup(v):
        v.put(stack+0x10,struct.pack("<III",out,start,max_count-start))
        v.put(out,prefix)
        v.put(out+52*max_count,guard)
    collector=COLLECTORS[section]
    buf,_=vm.run(normalized,entry=collector[0],abi={"r4":node,"r5":count,"r6":pno<<12,"r7":rdid},
                 setup=setup,allowed=collector,allowed_extra=(LOOKUP,LEAF),
                 budget=count*90+300,output_size=52*max_count+16)
    w=FORMATS[section][0]
    hits=0
    for i in range(count):
        row=wire[w*i:w*(i+1)]
        edge,_,owner=split(row)
        if owner!=rdid:continue
        hits+=1
        modes,ends,_,_=expected_range(row,section)
        actual=(pno<<12)|edge
        if section==8 and actual in expected and modes.count(3)==1:
            old_m,old_ends=expected[actual]
            side=1 if modes[0]==3 else 0
            new_m=list(old_m);new_m[side]=modes[side]
            new_ends=list(old_ends);new_ends[side]=ends[side]
            expected[actual]=(tuple(new_m),tuple(new_ends))
        else:
            if actual in expected:
                raise ValueError("control outside covered merge domain")
            expected[actual]=(modes,ends)
    n=vm.regs()["r0"]; total=start+n
    if total!=len(expected) or buf[52*total:52*max_count]!=bytes(52*(max_count-total)) or buf[-16:]!=guard:
        raise ValueError(f"collector count or output bounds differ: {total} / {len(expected)}")
    readback=[]
    for i,(key,output) in enumerate(expected.items()):
        row=buf[i*52:(i+1)*52]
        actual,owner=struct.unpack_from("<II",row)
        mode,ends=ranges(row[8:])
        if key!=actual or owner!=rdid or (mode,ends)!=output:
            raise ValueError(f"collector row differs: index={i}, key={key}, actual={actual:08x}")
        readback.append({"parcel":pno,"edge":key&4095,"selectors":mode,"ranges":ends})
    public={"parcel":pno,"rd":rdid,"section":section,
            "source_table_rows":count,"source_rows_matching_rd":hits,"existing_rows":start,
            "returned":n,"total":total,"steps":vm.steps,
            "logical_row_sha256":digest(buf[:52*total]),"rows":readback}
    return public,(buf[:52*total],expected)

def run(mod,vm,db):
    new,node,out,stack=vm_factory(mod,vm)
    mp=pin(db/"BNLZ.MP0",MP0_SHA)
    rd=pin(db/"BNL.RD",RD_SHA)
    cty=pin(db/"BNLZ.CTY",CTY_SHA)
    from ncdr_mac.zip1 import decode_bytes
    ct=decode_bytes(cty)[1]
    for i,name in [(357959,b"DELFT"),(512886,b"EMMEN")]:
        row=rd[94+60*i:94+60*(i+1)]
        city=int.from_bytes(row[:4],"little")
        if row[24:60].split(b"\0",1)[0]!=b"OUDE DELFT" or ct[128+178*city:164+178*city].split(b"\0",1)[0]!=name:
            raise ValueError("wrong reviewed district")
    observations=[]
    effects=[]
    selected=((7,0,(0,1)),(8,5527,(15,16,44,45,307,315,407)),
              (9,2,(0,)),(9,343,(0,1,2)))
    for section,pno,targets in selected:
        raw=parcel(mp,pno)
        wire,n=table(raw,section)
        normalized,steps=normalize(new,node,out,section,wire,n)
        w,s,_,_=FORMATS[section]
        item={"section":section,"parcel":pno,"count":n,"wire_width":w,"ram_width":s,
              "unpacked_parcel_sha256":digest(raw),"wire_sha256":digest(wire),
              "native_normalizer_steps":steps,"cases":[]}
        for j in targets:
            source=wire[w*j:w*(j+1)]
            norm=normalized[s*j:s*(j+1)]
            edge,_,owner=split(source)
            result=decode(new,node,out,section,norm,source)
            item["cases"].append(dict(result,ordinal=j,edge=edge,rd=owner))
        observations.append(item)
        if section==8:
            effects += [collect(new,node,out,stack,pno,i,8,normalized,wire,n)[0] for i in (357959,512886)]
            s7,c7=table(raw,7)
            normalized7,_=normalize(new,node,out,7,s7,c7)
            q,initial=collect(new,node,out,stack,pno,357959,7,normalized7,s7,c7)
            r,_=collect(new,node,out,stack,pno,357959,8,normalized,wire,n,initial=initial)
            effects += [q,r]
    return {"mp0_sha256":MP0_SHA,"rd_sha256":RD_SHA,"cty_sha256":CTY_SHA,
            "trace_scope":"unchanged stock record converters/decoder/collector; MP0 parcel loaded by host, no live DB or CE services",
            "formats":observations,"collectors":effects,
            "native_selection_proven":False,"release":"NO_GO"}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for v in ("rom_modules","vm","db"):p.add_argument(v,type=Path)
    p.add_argument("--all-ranges",action="store_true",help="local full range receipt; public default reports only discriminating witnesses")
    a=p.parse_args()
    result=run(a.rom_modules,a.vm,a.db)
    if not a.all_ranges:
        for c in result["collectors"]:
            c["rows"]=[r for r in c["rows"] if r["edge"] in (39,64,335,345)]
    print(json.dumps(result,sort_keys=True,indent=2))
