"""H22 decode of pinned H6 author resources using existing H21 VM and OEM leaves.

Each leaf has caller-owned buffers; only actual stock-produced bit, table, and
window data carry across calls. Never entered an allocator wrapper past its
dependency, never resumptions with synthetic allocations or service replies.
"""
import argparse
import json
from pathlib import Path
import struct
import sys
from zipfile import ZipFile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "h21_process"))
from bitstream import digest, read_u32, signed, vm_factory
from graph_scope import PROFILES, catalogue

INPUTS = ("kharkiv", "kharkiv-pisochyn")
ENGINE = (0x109bc3c, 0x109c676)
CODES = (0x10aceac, 0x10ad49e)
COPIES = ((0xff87cc, 0xff87d2), (0x1fcb2a4, 0x1fcb4ff), (0x10acd88, 0x10ace62),
          (0x10b2c90, 0x10b2f66))
STREAM, BLOCKS, RING, WIRE, CSTATE = (0x16000000 + j*0x10000 for j in range(5))
SRC, ROOT, WIDTH, TABLE, USED, SCRATCH, BLENS = (0x17000000 + j*0x10000 for j in range(7))
W = 32768

def need(x, why):
    if not x:
        raise ValueError(why)

def unpack_zmember(new, out, stack, member, logical):
    need(6<len(member)<=65535 and 0<logical<=65535 and member[:2]==b"\x78\xda",
         "expected a bounded zlib member from a pinned H6 compiler")
    raw = member[2:]
    pos, bits, bitbuf, at = 0, 0, 0, 0
    history = bytes(W)
    output = bytearray()
    blocks = []

    def build(depths, simple, nbits, base=0, extra=0, prev=b"", count=0):
        v = new()
        def setup(v):
            v.put(stack-0x400,bytes(0x400))
            v.put(stack+0x10,struct.pack("<6I",extra,ROOT,WIDTH,TABLE,USED,SCRATCH))
            v.put(SRC,struct.pack(f"<{len(depths)}I",*depths))
            v.put(ROOT,bytes(4))
            v.put(WIDTH,struct.pack("<I",nbits))
            v.put(TABLE,prev.ljust(1440*8,b"\0"))
            v.put(USED,struct.pack("<I",count))
            v.put(SCRATCH,bytes(4*len(depths)))
        v.run(b"",entry=0x10ad4bc,allowed=(0x10ad4bc,0x10ad852),
              setup=setup,abi=dict(r4=SRC,r5=len(depths),r6=simple,r7=base),budget=300000)
        ptr, width, n = (read_u32(v,k,0) for k in (ROOT,WIDTH,USED))
        need(signed(v.regs()["r0"])==0 and TABLE<=ptr<TABLE+n*8 and count<n<=1440,
             "stock Huffman builder did not return a table")
        return v.read(TABLE,n*8),ptr,width,n,v.steps

    def invoke(entry, state, *, stop=None, extra=None, code=False, size=1, budget=20000, trace=None):
        v=new()
        def setup(v):
            v.put(WIRE,raw)
            v.put(RING,history)
            args=(WIRE+pos,len(raw)-pos,0,out,size,0,0,0,0x109c6fc,0x109c734,0,0,0,0)
            v.put(STREAM,struct.pack("<14I",*args))
            defaults = {0x1c:bits,0x20:bitbuf,0x28:RING,0x2c:RING+W,
                        0x30:RING+at,0x34:RING+at}
            defaults.update(state)
            v.put(BLOCKS,struct.pack("<16I",*(defaults.get(4*k,0) for k in range(16))))
            if extra:
                extra(v)
        buf,_=v.run(b"",entry=entry,allowed=CODES if code else ENGINE,
                    allowed_extra=COPIES,setup=setup,abi=dict(r4=BLOCKS,r5=STREAM,r6=0xfffffffb),
                    **({"observer":trace,"watch":((RING,RING+W,"window"),)} if trace else {}),
                    **({} if stop is None else {"stop_at":stop}),output_size=size,budget=budget)
        return v,buf

    def live_regs(v):
        r=v.regs()
        return r["r12"]-WIRE,r["r8"],r["r10"]

    for _ in range(32):
        # Peek just enough bits to nominate which audited native dispatch branch to stop at.
        # The native branch and native BFINAL write are separately checked.
        marker=(bitbuf&((1<<bits)-1)) | (raw[pos]<<bits)
        final,typ=marker&1,(marker>>1)&3
        need(typ in (1,2),"H22 audited author controls require Huffman blocks")
        startbit=pos*8-bits
        if typ==1:
            v,_=invoke(0x109bd28,{},stop=0x109be22)
            pos,bits,bitbuf=live_regs(v)
            need(read_u32(v,BLOCKS,0x18)==final and bitbuf&7==(final|2),
                 "fixed header disagrees with stock decoder")
            bits-=3
            bitbuf>>=3
            vhead=v.steps
            lwidth,dwidth,ll,dd=9,5,0x10dac70,0x10dbc70
            tables,builder_receipt=b"",{}
        else:
            v,_=invoke(0x109bd28,{},stop=0x109c14e)
            r=v.regs(); hdr=read_u32(v,BLOCKS,4)
            pos,bits,bitbuf=live_regs(v)
            bits-=14
            bitbuf>>=14
            vhead=v.steps
            nl,nd,nc=(hdr&31)+257,((hdr>>5)&31)+1,(hdr>>10)+4
            need(read_u32(v,BLOCKS,0x18)==final and (r["r1"],r["r5"],r["r6"])==(0x109c6fc,nl+nd,4),
                 "unexpected dynamic header dependency")
            n=nl+nd
            need(pos*8-bits==startbit+17 and 258<=n<=316 and 4<=nc<=19,"dynamic dimensions")
            def lengths(v):
                v.put(BLENS,bytes(n*4))
            v,_=invoke(0x109bd28,{0:4,4:hdr,0xc:BLENS,0x18:final,0x24:TABLE},stop=0x109c246,extra=lengths)
            need(v.regs()["r0"]==0x10ad854,"native alphabet boundary")
            depth=struct.unpack("<19I",v.read(BLENS,76))
            reading_depths=v.steps
            pos,bits,bitbuf=live_regs(v)
            cl_table,cl,cbits,c,cl_steps=build(depth,19,7)
            def ordered(v):
                lengths(v)
                v.put(TABLE,cl_table)
            v,_=invoke(0x109bd28,{0:5,4:hdr,0xc:BLENS,0x10:cbits,0x14:cl,0x18:final,0x24:TABLE},
                       stop=0x109c450,extra=ordered)
            seq=struct.unpack(f"<{n}I",v.read(BLENS,n*4))
            reading_lengths=v.steps
            pos,bits,bitbuf=live_regs(v)
            need(seq[256]>0,"missing EOB code")
            tables,ll,lwidth,lc,ll_steps=build(seq[:nl],257,9,0x10d40ac,0x10d4128)
            tables,dd,dwidth,dc,dd_steps=build(seq[nl:],0,6,0x10d41a4,0x10d421c,tables,lc)
            builder_receipt=dict(counts=[nl,nd,nc],widths=[cbits,lwidth,dwidth],table_sizes=[c,lc,dc-lc],
                                 alphabet_read_steps=reading_depths,length_read_steps=reading_lengths,
                                 tree_build_steps=[cl_steps,ll_steps,dd_steps],
                                 first_stock_stop="0x0109c14e before stock zalloc")
        payload_bit=pos*8-bits
        def codes(v):
            v.put(CSTATE,struct.pack("<4I2B2x2I",0,0,0,0,lwidth,dwidth,ll,dd))
            if tables:
                v.put(TABLE,tables)
        # Record actual use of history when decoding later blocks. The output
        # drain reads freshly written bytes; a read of an untouched offset here
        # must originate in the earlier block's preserved window.
        previous_read_bytes=0
        changed=bytearray(W)
        def observe_history(e):
            nonlocal previous_read_bytes
            start=e["addr"]-RING
            length=e["size"]
            need(0<=start<=W-length,"native window access extent")
            if e["kind"]=="WRITE":
                changed[start:start+length]=bytes([1])*length
            else:
                previous_read_bytes+=length-sum(changed[start:start+length])
        v,buf=invoke(0x10aceac,{4:CSTATE,0x18:final},extra=codes,code=True,
                     size=logical-len(output)+8,budget=8_500_000,
                     trace=observe_history if blocks else None)
        produce=read_u32(v,STREAM,0x14)
        output.extend(buf[:produce])
        pos=read_u32(v,STREAM,0)-WIRE
        bits,bitbuf=(read_u32(v,BLOCKS,k) for k in (0x1c,0x20))
        at=read_u32(v,BLOCKS,0x34)-RING
        need(signed(v.regs()["r0"])==1 and read_u32(v,CSTATE,0)==8,"native block not at EOB")
        need(read_u32(v,BLOCKS,0x30)==RING+at and 0<=at<W,"stock ring unread or invalid")
        need(len(output)<=logical and 0<=bits<8 and pos*8-bits>payload_bit,"stock block extent")
        history=v.read(RING,W)
        blocks.append(dict(type=typ,final=bool(final),header_bit=startbit,symbol_bit=payload_bit,
                           end_bit=pos*8-bits,output_extent=produce,window_write_offset=at,
                           header_steps=vhead,decode_steps=v.steps,
                           previous_block_read_bytes=previous_read_bytes if blocks else None,
                           **builder_receipt))
        if final:
            break
    else:
        raise ValueError("block budget")
    oracle = zlib.decompressobj()
    decoded = oracle.decompress(member, logical+1)
    need(len(output)==logical and bytes(output)==decoded and oracle.eof
         and not oracle.unused_data and not oracle.unconsumed_tail,"independent output/extent mismatch")
    need(pos==len(raw)-4,"native payload byte extent (zlib footer excluded)")
    return dict(output_sha256=digest(output),output_size=len(output),packed_sha256=digest(member),
                packed_size=len(member),native_deflate_bytes=pos,blocks=blocks,
                direct_abi_calls=True,stock_wrapper_completed=False)

def stock_cold_wrapper(new,out,member,logical):
    """For this input size, genuine wrapper stops before a live allocator result."""
    v=new()
    observed={"input_reads":0,"output_writes":0}
    node=0x10000000
    def trace(e):
        if e["kind"]=="READ" and "packed" in e["provenance"]:
            observed["input_reads"]+=1
        if e["kind"]=="WRITE" and "out" in e["provenance"]:
            observed["output_writes"]+=1
    try:
        v.run(member,entry=0x1053ed0,abi=dict(r4=out,r5=logical,r6=node,r7=len(member)),
              allowed=(0xfd1000,0x10b3fb8),allowed_extra=((0x1fa1000,0x1fdffff),),
              output_size=logical,budget=10000,observer=trace,
              watch=((node,node+len(member),"packed"),(out,out+logical,"out")))
    except ValueError as error:
        need(str(error)=="external control transfer fffffde7" and v.pc==0x1fa8da6,
             "unverified native wrapper boundary")
        need(observed=={"input_reads":0,"output_writes":0},"unexpected native wrapper progress")
        return dict(entry="0x01053ed0",steps=v.steps,last_native_pc="0x01fa8da6",
                    service="GetTickCount",target="0xfffffde7",**observed)
    raise ValueError("claim boundary changed; investigate rather than assume success")

def open_profile(path, profile):
    need(digest(path.read_bytes())==PROFILES[profile][0],"profile archive revision")
    with ZipFile(path) as z:
        manifest=json.loads(z.read("H6-MANIFEST.json"))
        need(manifest.get("native_accepted") is False and manifest.get("drivable") is False,"lab marker")
        def load(resource, suffix):
            [file]=[f for f in z.namelist() if f.endswith(suffix)]
            b=z.read(file)
            need(digest(b)==manifest["resources"][resource]["output_sha256"],"manifest resource revision")
            return b
        return load("MP0",".mp0lab"),load("FEA",".fealab"),load("CTY","CTY.NON_DRIVABLE.zip1lab")

def selected(mp,fea,cty,profile):
    slot=40 if profile=="kharkiv" else 19
    *_,off,logical,span=catalogue(mp)[slot]
    yield dict(resource="MP0",parcel=slot,offset=off),mp[off:off+span],logical
    # Pick a single compressed low-output L0 cell by a fixed (logical, slot) ordering.
    nx,ny=struct.unpack_from(">II",fea,124)
    start=struct.unpack_from(">I",fea,172)[0]
    end=start+10*(nx*ny+1)
    need(176<=start<end<=len(fea),"FEA L0 catalogue extent")
    rows=list(struct.iter_unpack(">IIH",fea[start:end]))
    need(rows[0][0]==end and rows[-1][1:]==(0,0),"FEA L0 bounds")
    cells=[]
    for i,((a,n,k),(z,_,_)) in enumerate(zip(rows,rows[1:])):
        if end<=a<z<=len(fea) and k and n>z-a>6 and fea[a:a+2]==b"\x78\xda":
            cells.append((n,i,a,z,k))
    n,i,a,z,k=min(cells)
    yield dict(resource="FEA",level=0,cell=i,offset=a,record_count=k),fea[a:z],n
    magic,block_size,n,max_stored,a,z=struct.unpack_from("<4sIIIII",cty)
    need(magic==b"zip\x01" and 0<n<=block_size and a==24 and z==len(cty)
         and max_stored==z-a, "single-block ZIP1 CTY catalogue")
    yield dict(resource="ZIP1 CTY",block=0,offset=a),cty[a:z],n

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("modules",type=Path)
    ap.add_argument("vm_dir",type=Path)
    ap.add_argument("profile",choices=INPUTS)
    ap.add_argument("archive",type=Path)
    ap.add_argument("--only",choices=("MP0","FEA","ZIP1 CTY"))
    args=ap.parse_args()
    new,out,stack=vm_factory(args.modules,args.vm_dir)
    data=open_profile(args.archive,args.profile)
    rows=[]
    for info,member,n in selected(*data,args.profile):
        if not args.only or args.only==info["resource"]:
            boundary=stock_cold_wrapper(new,out,member,n)
            rows.append(info | unpack_zmember(new,out,stack,member,n) |
                        {"cold_common_wrapper":boundary})
    print(json.dumps(dict(profile=args.profile,archive_sha256=PROFILES[args.profile][0],
                          scope="compiler_payloads_stock_decoding_leaves_not_CE_reader",
                          resource_sha256=dict(zip(("MP0","FEA","CTY"),map(digest,data))),
                          controls=rows),indent=2,sort_keys=True))

if __name__=="__main__":
    main()
