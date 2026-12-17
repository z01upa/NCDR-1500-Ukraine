#!/usr/bin/env python3
"""Evidence only: S6 OEM comparison and Košice-scoped external containers."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys
import zlib
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools.ncdr219_s4 import BASE,fixed_inputs,write
from tools.s4_field_291 import VM,NODE,OUT,ARGS
from tools.first_street_gate import digest

def unpack_s6(raw,rom):
    s,c=zip(*struct.iter_unpack("<HH",raw[:44]))
    start,stop=s[6:8]
    payload=raw[start:stop]
    copy=struct.unpack_from("<I",rom,0x0304DACC-BASE)[0]
    if copy!=0x00FF87CC:
        raise ValueError("unknown copy thunk")
    vm=VM(rom)
    actual,_=vm.run(payload,entry=0x0304D994,allowed=(0x0304D994,0x0304DA18),
                  copy_target=copy,copy_sites={0x0304DA00:(1,52)},abi={"r5":c[6],"r6":NODE},
                  budget=6000,output_size=c[6]*58)
    at=0
    rows=[]
    expected=bytearray(c[6]*58)
    while at<len(payload):
        k=len(rows)
        span,x,y=struct.unpack_from("<BHH",payload,at)
        if span<5 or span>57 or at+span>len(payload):
            raise ValueError("invalid OEM S6 extent")
        if x>=c[5]:raise ValueError("S6 edge ID outside S5")
        expected[k*58]=span
        struct.pack_into("<HH",expected,k*58+2,x,y)
        expected[k*58+6:k*58+span+1]=payload[at+5:at+span]
        row=dict(row=k,source_offset=start+at,span=span,key=x,word_at3=y,
                 kind_at5=payload[at+5] if span>5 else None,
                 opaque_prefix_hex=payload[at+5:at+15].hex(),
                 text_candidate=payload[at+15:at+span].split(b"\0")[0].decode("ascii",errors="replace"),
                 key_offset=start+at+1,word_at3_offset=start+at+3,
                 remap_key_for_S0=False,remap_other_fields="UNKNOWN")
        rows.append(row);at+=span
    if at!=len(payload) or len(rows)!=c[6] or actual!=expected:
        raise ValueError("S6 projected buffer differs from OEM unpack")
    steps=vm.steps
    mask=struct.unpack_from("<H",rom,0x02FFFC06-BASE)[0]
    if mask!=0xfff:raise ValueError("unexpected S6 comparator mask")
    comps=[]
    for t in rows:
        k=t["row"];r=t["key"]
        for wanted in (r,r+1,max(0,r-1)):
            packed=0xA1234000|wanted
            projection=actual[k*58:(k+1)*58]
            vm.run(projection,entry=0x02FFFB2C,allowed=(0x02FFFB2C,0x02FFFB46),
                abi={"r4":NODE,"r5":ARGS},setup=lambda v:v.put(ARGS,struct.pack("<I",packed)),
                budget=25)
            unsigned=vm.regs()["r0"]
            result=unsigned-(1<<32) if unsigned>=1<<31 else unsigned
            expected_sign=(r>wanted)-(r<wanted)
            if result!=expected_sign:
                raise ValueError("S6 comparator does not order by edge key")
            comps.append(dict(row=k,packed_query=f"{packed:#010x}",low12=wanted,stored_word=r,result=result))
    # Record carries an edge key, not a local S0 index, even where the numbers coincide.
    return dict(mode="HOST_PERTURBATION",loader="0x0304D994",memcpy="documented modeled transfer",
         comparator="0x02FFFB2C: u16(RAM+2) versus candidate & 0x0fff",loader_steps=steps,
         count=len(rows),key314_matches=[r for r in rows if r["key"]==314],
         structural_counterexamples=[r for r in rows if r["key"]>=c[0]],
         field_domains={"length_0":"VERIFIED_DISK_RECORD_LENGTH",
            "u16_at1":"VERIFIED_LOCAL_S5_KEY",
            "u16_at3":"UNKNOWN_SEMANTIC_DOMAIN; copied to 60-byte result +4",
            "payload_at5":"VERIFIED_COPY_EXTENT; kind/text suggest sign/route display; internal references UNKNOWN"},
         pinned_context="0x03000710 passes context+0x3c, count+0x40, stride 58, comparator 0x02FFFB2C and emitter 0x0300023C to selector",
         rows=rows,comparator_controls=comps)

def strong_zlib(blob,size):
    if not 0<size<=4*1024*1024:raise ValueError("invalid cell logical size")
    z=zlib.decompressobj(); out=z.decompress(blob,size+1)
    if not z.eof or z.unused_data or z.unconsumed_tail or len(out)!=size:
        raise ValueError("bad whole-stream proof")
    return out

def fea(data,point,terminal):
    if not data.startswith(b"(*$SIEMENS&^)"):
        raise ValueError("unrecognized FEA magic")
    levels=struct.unpack_from(">I",data,88)[0]
    if levels!=4:raise ValueError("unexpected profile")
    layers=[]
    for l in range(levels):
        lo=100+76*l
        x,y,X,Y,dx,dy,nx,ny,*_,ptr=struct.unpack_from(">19i",data,lo)
        if ((X-x)//dx+1,(Y-y)//dy+1)!=(nx,ny):
            raise ValueError("grid bounds do not reproduce dimensions")
        end=ptr+10*(nx*ny+1)
        expected_next=struct.unpack_from(">I",data,lo+76+72)[0] if l+1<levels else len(data)
        if struct.unpack_from(">I",data,ptr)[0]!=end or struct.unpack_from(">I",data,end-10)[0]!=expected_next:
            raise ValueError("FEA layer boundary mismatch")
        xx,yy=((point[0]-x)//dx,(point[1]-y)//dy)
        terminal_cell=((terminal[0]-x)//dx,(terminal[1]-y)//dy)
        bit=[]
        for mode,i in (("x_fast",yy*nx+xx),("y_fast_control",xx*ny+yy)):
            ix=ptr+10*i
            a,n,count=struct.unpack_from(">IIH",data,ix)
            b=struct.unpack_from(">I",data,ix+10)[0]
            if not end<=a<=b<=expected_next:
                raise ValueError("bad cell span")
            cell=dict(candidate_orientation=mode,record_disk_offset=ix,payload_pointer=a,
                      packed_span=b-a,logical_size_field=n,record_count_field=count)
            if n:
                plain=strong_zlib(data[a:b],n)
                anchor=struct.unpack_from(">ii",plain,8)
                cell.update(decoded_sha256=hashlib.sha256(plain).hexdigest(),
                            first_anchor_candidate=anchor,
                            first_anchor_in_target_cell=(x+xx*dx<=anchor[0]<x+(xx+1)*dx and y+yy*dy<=anchor[1]<y+(yy+1)*dy),
                            KOSICE_label_found=b"KOSICE" in plain)
            elif a!=b:
                raise ValueError("nonempty zero-size cell")
            bit.append(cell)
        layers.append(dict(level=l,descriptor_offset=lo,grid=(nx,ny),grid_extent=(x,y,X,Y),step=(dx,dy),
             directory=ptr,data_start=end,data_end=expected_next,target_cell=(xx,yy),
             new_end_same_cell=tuple(terminal_cell)==(xx,yy),candidate_windows=bit))
    return dict(status="SPATIAL_GRID_AND_SELECTED_WINDOWS_VERIFIED_PAYLOAD_REFERENCES_UNKNOWN",
                observed_locator="big-endian grid descriptors and independent 10-byte cells; first field absolute file offset",
                candidate_order_evidence="x_fast windows hold locally anchored feature payloads; y_fast tested as alternative",
                S0_ordinal_dependency="UNKNOWN; no typed interior payload reference from FEA to local MP0 S0 was established",
                layers=layers)

def rt(data,rom):
    if not data.startswith(b"zip\x01"):raise ValueError("unrecognized RT container")
    size,total,_=struct.unpack_from("<III",data,4)
    n=(total+size-1)//size
    if size!=3072 or n>10000:raise ValueError("unexpected RT block cadence")
    ptrs=struct.unpack_from("<"+"I"*(n+1),data,16)
    if ptrs[0]!=16+4*(n+1) or ptrs[-1]!=len(data) or any(a>=b for a,b in zip(ptrs,ptrs[1:])):
        raise ValueError("invalid RT block extent")
    sha=hashlib.sha256()
    header=None
    for i,(a,b) in enumerate(zip(ptrs,ptrs[1:])):
        plain=strong_zlib(data[a:b],min(size,total-size*i))
        if i==0:header=plain[:94]
        sha.update(plain)
    kind=struct.unpack_from("<H",header,84)[0]
    loc=0x02FFA294
    if rom[loc-BASE:loc-BASE+2]!=bytes.fromhex("16e1") or kind!=22:
        raise ValueError("historical type-comparison pin mismatch")
    return dict(status="CONTAINER_VERIFIED_NO_TYPED_LOCAL_ORDINAL_REFERENCE_ESTABLISHED",
        verified_streams=n,logical_bytes=total,logical_sha256=sha.hexdigest(),logical_type=kind,
        dataset=header[48:64].split(b"\0")[0].decode("ascii"),
        rejected_numeric_candidate={"file_type":kind,"pc":f"{loc:#010x}","raw":"16e1",
          "why":"Immediate 22 is used in a mutable firmware-global comparison, not proved to come from RT bytes."},
        remap_required="UNKNOWN",note="Physical zip chunk numbers are not an MP0 tile-id mapping.")

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("source","module","plan","out"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();raw,code,_=fixed_inputs(a.source,a.module)
    span=json.loads(a.plan.read_text()); new=span["geometry"]["terminal_coordinate"]
    folder=a.source.parent; rf=folder/"EUZ.RT"; ff=folder/"EUZ.FEA"
    before={x.name:digest(x) for x in (a.source,rf,ff)}
    A=unpack_s6(raw,code); B=fea(ff.read_bytes(),(2125023,4871537),new); C=rt(rf.read_bytes(),code)
    if before!={x.name:digest(x) for x in (a.source,rf,ff)}:raise ValueError("original changed")
    a.out.mkdir(parents=True,exist_ok=True)
    write(a.out/"S6_DEPENDENCIES.json",A)
    write(a.out/"RT_FEA_DEPENDENCIES.json",dict(original_sha256=before,FEA=B,RT=C))
