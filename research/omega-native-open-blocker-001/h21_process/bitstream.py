"""H21 unchanged SH-4 bitstream leaves; no CE execution or allocator substitution.

Usage: python bitstream.py PRIVATE_MODULES VM_SOURCE_DIR ORIGINAL_BNLZ_MP0
The parent checkout's h20_media/native_boundaries.py supplies pinned module metadata.
A local install of the H18/H19 pypcode dependency is required for the pinned VM.
"""
import hashlib
import json
import struct
import sys
import zlib
from pathlib import Path

try:
    from native_boundaries import PINS
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "h20_media"))
    from native_boundaries import PINS

VM_SHA = "9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8"
OE_SHA = "5ad008eb92031ca067cdbfae50b6d98d9865665247c64650f409f561c85bbd3a"

def digest(x): return hashlib.sha256(x).hexdigest()

def vm_factory(modules, vm_dir):
    if digest((vm_dir / "s4_field_291.py").read_bytes()) != VM_SHA:
        raise ValueError("VM source revision")
    sys.path.insert(0, str(vm_dir))
    from s4_field_291 import VM, OUT, STACK
    sections = []
    for name in ("NavigationRem.dll", "coredll.dll"):
        d = modules / name
        raw = (d / "module.json").read_bytes()
        if digest(raw) != PINS[name]:
            raise ValueError("module metadata revision")
        for row in json.loads(raw)["sections"]:
            b = (d / f"section_{row['index']}.bin").read_bytes()
            if digest(b) != row["sha256"]:
                raise ValueError("module section revision")
            sections.append((row["runtime_va"] - 0x2000000,
                             b.ljust(row["virtual_size"], b"\0")))
    class Cold(VM):
        def put(self, a, data):
            if any(a < base+len(b) and base < a+len(data) for base,b in sections):
                raise ValueError("read-only original module")
            return super().put(a,data)
        def read(self, a, n):
            for base, b in sections:
                if base <= a <= base + len(b) - n:
                    return b[a-base:a-base+n]
            return super().read(a, n)
    def new():
        v = Cold(sections[0][1])
        v.base = sections[0][0]
        return v
    return new, OUT, STACK

def read_u32(v, base, off):
    return struct.unpack("<I", v.read(base+off, 4))[0]

def signed(n): return n if n < (1 << 31) else n - (1 << 32)

def run(modules, vm_dir, original):
    new, out, stack = vm_factory(modules, vm_dir)
    stream, blocks, ring, inp, codes = 0x16000000, 0x16100000, 0x16200000, 0x16300000, 0x16400000
    # Only original block engine, copy, and small independently invoked codes leaf.
    engine = (0x109bc3c, 0x109c676)
    memcpy = ((0xff87cc, 0xff87d2), (0x1fcb2a4, 0x1fcb4ff))
    drain = (0x10acd88, 0x10ace62)
    fast_codes = (0x10b2c90,0x10b2f66)
    # Python is an external output oracle only. These fixtures never dispatch alloc/free.
    def setup_stream(v, wire, cap):
        v.put(inp, wire)
        v.put(ring, bytes(32768))
        stream_args = (inp, len(wire), 0, out, cap, 0, 0, 0, 0x109c6fc, 0x109c734, 0, 0, 0, 0)
        v.put(stream, struct.pack("<14I", *stream_args))
    def blocks_args(v, code_word=0):
        v.put(blocks, struct.pack("<16I", 0, code_word, 0, 0, 0, 0, 0, 0,
                                  0, 0, ring, ring+32768, ring, ring, 0, 0))
    def stats(v):
        return dict(mode=read_u32(v,blocks,0), last=read_u32(v,blocks,0x18),
                    total_in=read_u32(v,stream,8), total_out=read_u32(v,stream,0x14),
                    bit_count=read_u32(v,blocks,0x1c),
                    bit_buffer=read_u32(v,blocks,0x20))
    def stored(data, final=True):
        assert len(data) <= 65535
        return bytes([int(final)]) + struct.pack("<HH",len(data),len(data)^0xffff) + data
    wire1 = stored(b"")       # covered zero-LEN branch
    wire2 = stored(b"OLE-2026") # positive ALIGNED LEN and live byte transfer
    wire3 = stored(b"omega ",False) + stored(b"native") # BFINAL continuation and second LEN
    wire4 = wire2[:-3] # well-formed prefix, expect incomplete data, not STREAM_END
    rows=[]
    for label,wire,expected,res,mode in [
        ("stored_empty",wire1,b"",1,8), ("stored",wire2,b"OLE-2026",1,8),
        ("stored_two_blocks",wire3,b"omega native",1,8),
        ("stored_incomplete",wire4,b"OLE-2",0,2),
    ]:
        v=new()
        def setup(v):
            setup_stream(v,wire,64)
            blocks_args(v)
        buf,_=v.run(b"",entry=0x109bd28,allowed=engine,allowed_extra=(drain,*memcpy),
                    setup=setup,abi=dict(r4=blocks,r5=stream,r6=0xfffffffb),budget=3000)
        got=stats(v)
        assert buf[:got["total_out"]]==expected and got["mode"]==mode
        assert signed(v.regs()["r0"])==res and got["total_in"]==len(wire)
        oracle=zlib.decompressobj(wbits=-15)
        assert oracle.decompress(wire)==expected and oracle.eof==(res==1)
        rows.append(dict(case=label, wire_hex=wire.hex(), steps=v.steps,
                         status=res, out_sha256=digest(expected), **got))

    mp = original.read_bytes()
    if digest(mp) != OE_SHA:
        raise ValueError("original MP0 hash")
    def parcel(n):
        off, logical, stored_len = struct.unpack_from("<IHH",mp,114+24*n+16)
        member = mp[off:off+stored_len]
        assert stored_len != logical and len(member) == stored_len
        assert len(zlib.decompress(member)) == logical
        return member
    fixed=[]
    for label,member in [
        ("fixed_literal",bytes.fromhex("78018b000000590059")),
        ("fixed_length_distance",bytes.fromhex("780173747276711cc5a398ca1800fdd29bdd")),
        ("fixed_original_BeNeLux_MP0_4211",parcel(4211)),
    ]:
        raw = member[2:] # keep the authentic Adler trailer as available bit lookahead
        assert raw[0]&7==3  # one final block, BTYPE=1
        v=new()
        def fixed_header(v):
            setup_stream(v,raw,0)
            blocks_args(v)
        v.run(b"",entry=0x109bd28,stop_at=0x109be22,allowed=engine,
              setup=fixed_header,abi=dict(r4=blocks,r5=stream,r6=0xfffffffb),budget=512)
        h=v.regs()
        assert h["r12"]==inp+1 and h["r10"]&7==3 and h["r8"]==8
        assert read_u32(v,blocks,0x18)==1
        header_steps=v.steps
        decoded=zlib.decompress(member)
        v=new()
        def setup(v):
            setup_stream(v,raw[1:],len(decoded)+20)
            blocks_args(v,codes)
            # Separate worker ABI after consumption of 3 genuine header bits.
            v.put(blocks+0x18,struct.pack("<3I",1,h["r8"]-3,h["r10"]>>3))
            v.put(codes,struct.pack("<4I2B2x2I",0,0,0,0,9,5,0x10dac70,0x10dbc70))
        code_mode_writes=set()
        def observe(event):
            if event["kind"]=="WRITE" and event["addr"]==codes and event["size"]==4:
                code_mode_writes.add(event["value"])
        buf,_=v.run(b"",entry=0x10aceac,allowed=(0x10aceac,0x10ad49e),
                    allowed_extra=(fast_codes,drain,*memcpy),watch=((codes,codes+4,"codes-mode"),),
                    observer=observe,setup=setup,abi=dict(r4=blocks,r5=stream,r6=0xfffffffb),
                    output_size=len(decoded)+20,budget=30000)
        got=stats(v)
        mode=read_u32(v,codes,0)
        assert buf[:got["total_out"]]==decoded and mode==8 and signed(v.regs()["r0"])==1
        assert got["total_in"]+1==len(raw)-4
        if label=="fixed_literal":
            assert 6 in code_mode_writes # LIT
        if label=="fixed_length_distance":
            assert 5 in code_mode_writes # COPY
        fixed.append(dict(case=label,wire_sha256=digest(member),header_steps=header_steps,
                          steps=v.steps,status=1,codes_mode=mode,codes_modes_seen=sorted(code_mode_writes),
                          out_sha256=digest(decoded),total_raw_bytes=got["total_in"]+1,**got))

    def dynamic_layout(raw):
        """Independent RFC1951 comparison, not input to the SH-4 stages."""
        cursor = 0
        word = int.from_bytes(raw, "little")
        def take(n):
            nonlocal cursor
            if cursor+n>len(raw)*8:
                raise ValueError("truncated host code-length description")
            r = (word>>cursor)&((1<<n)-1)
            cursor += n
            return r
        assert take(3)==5
        nl, nd, nc = take(5)+257, take(5)+1, take(4)+4
        order = (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15)
        lengths = [0]*19
        for k in order[:nc]:
            lengths[k] = take(3)
        count = [lengths.count(n) for n in range(8)]
        count[0] = 0
        nextcode = [0]*8
        for n in range(1,8):
            nextcode[n] = (nextcode[n-1]+count[n-1])*2
        cl = {}
        for sym,n in enumerate(lengths):
            if n:
                cl[n,nextcode[n]] = sym
                nextcode[n]+=1
        seq=[]
        while len(seq)<nl+nd:
            bits=0
            for n in range(1,8):
                bits=bits*2+take(1)
                if (n,bits) in cl:
                    sym=cl[n,bits]
                    break
            else:
                raise ValueError("bad host code-length code")
            if sym<16:
                seq.append(sym)
            elif sym==16:
                seq.extend([seq[-1]]*(take(2)+3))
            elif sym==17:
                seq.extend([0]*(take(3)+3))
            else:
                seq.extend([0]*(take(7)+11))
        assert len(seq)==nl+nd and seq[256]
        at, rem = divmod(cursor,8)
        used = at + bool(rem)
        return nl,nd,nc,lengths,seq,used,(8-rem)%8

    # Call only the allocation-free common tree builder, with caller-owned scratch.
    # All compression trees are generated by unmodified ROM from actual wire lengths.
    src, root, width, table, used, scratch, blens = [0x17000000 + j*0x10000 for j in range(7)]
    def build(depths, start, nbits, base, ext, tables, nused):
        v = new()
        def setup(v):
            v.put(stack-0x400,bytes(0x400))
            v.put(stack+0x10,struct.pack("<6I",ext,root,width,table,used,scratch))
            v.put(src,struct.pack(f"<{len(depths)}I",*depths))
            v.put(root,bytes(4))
            v.put(width,struct.pack("<I",nbits))
            v.put(table, tables.ljust(1440*8,b"\0"))
            v.put(used,struct.pack("<I",nused))
            v.put(scratch,bytes(len(depths)*4))
        v.run(b"",entry=0x10ad4bc,allowed=(0x10ad4bc,0x10ad852),setup=setup,
              abi=dict(r4=src,r5=len(depths),r6=start,r7=base),budget=150000)
        status = signed(v.regs()["r0"])
        ptr, bits, entries = (read_u32(v,x,0) for x in (root,width,used))
        assert status==0 and table<=ptr<table+entries*8 and nused<entries<=1440
        return v.read(table,entries*8),ptr,bits,entries,v.steps
    dynamics=[]
    for idx in (1286,3796):
        member = parcel(idx)
        expected = zlib.decompress(member)
        raw = member[2:]
        nl,nd,nc,depths,seq,used_raw,bit_count = dynamic_layout(raw)
        v=new()
        def setup(v):
            setup_stream(v,raw,2*len(expected))
            blocks_args(v)
        v.run(b"",entry=0x109bd28,stop_at=0x109c14e,allowed=engine,setup=setup,
              abi=dict(r4=blocks,r5=stream,r6=0xfffffffb),budget=512)
        regs=v.regs()
        hdr = read_u32(v,blocks,4)
        native_nl,native_nd,native_nc = (hdr&31)+257,((hdr>>5)&31)+1,(hdr>>10)+4
        assert (native_nl,native_nd,native_nc)==(nl,nd,nc)
        nl,nd,nc = native_nl,native_nd,native_nc
        assert (regs["r1"],regs["r5"],regs["r6"])==(0x109c6fc,nl+nd,4)
        header_steps=v.steps
        # Separate direct ABI calls with explicitly owned storage, not synthetic
        # returns from the stock allocation wrappers. Preserve genuine bit input.
        hdr_loaded=regs["r12"]-inp
        head_bits,head_buf=regs["r8"]-14,regs["r10"]>>14
        assert hdr_loaded*8-head_bits==17
        v=new()
        def btree_inputs(v):
            setup_stream(v,raw[hdr_loaded:],len(expected)+20)
            blocks_args(v)
            v.put(blens,bytes((nl+nd)*4))
            v.put(blocks,struct.pack("<4I",4,hdr,0,blens))
            v.put(blocks+0x18,struct.pack("<4I",1,head_bits,head_buf,table))
        v.run(b"",entry=0x109bd28,stop_at=0x109c246,allowed=engine,setup=btree_inputs,
              abi=dict(r4=blocks,r5=stream,r6=0xfffffffb),budget=3000)
        btree_steps=v.steps
        assert v.regs()["r0"]==0x10ad854
        native_depths=list(struct.unpack("<19I",v.read(blens,19*4)))
        assert native_depths==depths
        bregs=v.regs()
        btree_loaded=hdr_loaded+bregs["r12"]-inp
        assert btree_loaded*8-bregs["r8"]==17+3*nc
        tbl0,cl,cbits,n0,cl_steps=build(native_depths,19,7,0,0,b"",0)
        v=new()
        def dtree_inputs(v):
            setup_stream(v,raw[btree_loaded:],len(expected)+20)
            blocks_args(v)
            v.put(blens,bytes((nl+nd)*4))
            v.put(table,tbl0)
            v.put(blocks,struct.pack("<10I",5,hdr,0,blens,cbits,cl,1,bregs["r8"],bregs["r10"],table))
        v.run(b"",entry=0x109bd28,stop_at=0x109c450,allowed=engine,setup=dtree_inputs,
              abi=dict(r4=blocks,r5=stream,r6=0xfffffffb),budget=20000)
        dtree_steps=v.steps
        dregs=v.regs()
        native_seq=list(struct.unpack(f"<{nl+nd}I",v.read(blens,(nl+nd)*4)))
        assert native_seq==seq
        loaded = btree_loaded+dregs["r12"]-inp
        # Stock and oracle are allowed to have consumed different lookahead bytes.
        assert loaded*8-dregs["r8"]==used_raw*8-bit_count
        tbl1,ll,lbits,n1,ll_steps=build(native_seq[:nl],257,9,0x10d40ac,0x10d4128,b"",0)
        tbl2,dd,dbits,n2,dd_steps=build(native_seq[nl:],0,6,0x10d41a4,0x10d421c,tbl1,n1)
        v=new()
        def decoder_setup(v):
            setup_stream(v,raw[loaded:],len(expected)+20)
            blocks_args(v,codes)
            v.put(blocks+0x18,struct.pack("<3I",1,dregs["r8"],dregs["r10"]))
            v.put(table,tbl2)
            v.put(codes,struct.pack("<4I2B2x2I",0,0,0,0,lbits,dbits,ll,dd))
        buf,_=v.run(b"",entry=0x10aceac,allowed=(0x10aceac,0x10ad49e),
                    allowed_extra=(fast_codes,drain,*memcpy),
                    setup=decoder_setup,abi=dict(r4=blocks,r5=stream,r6=0xfffffffb),
                    output_size=len(expected)+20,budget=150000)
        got=stats(v)
        assert buf[:got["total_out"]]==expected and read_u32(v,codes,0)==8
        assert signed(v.regs()["r0"])==1 and got["total_in"]+loaded==len(raw)-4
        dynamics.append(dict(case="dynamic_original_BeNeLux",parcel=idx,wire_sha256=digest(member),
                             hlit=nl,hdist=nd,hclen=nc,header_steps=header_steps,
                             header_stop="before_zalloc",allocation_items=nl+nd,allocation_item_size=4,
                             code_lengths_tree_steps=cl_steps,literal_tree_steps=ll_steps,
                             distance_tree_steps=dd_steps,code_lengths_tree_bits=cbits,
                             tree_widths=[lbits,dbits],tree_entries=[n0,n1,n2-n1],
                             header_bytes_loaded=loaded, btree_lengths_steps=btree_steps,
                             dtree_lengths_steps=dtree_steps,
                             symbol_start_bit=loaded*8-dregs["r8"],
                             total_raw_bytes=got["total_in"]+loaded,step_decode=v.steps,
                             out_sha256=digest(expected),status=1,**got))
    return dict(scope="isolated_native_block_engine_caller_owned_no_CE",
                stored=rows,fixed=fixed,dynamic=dynamics)


if __name__=="__main__":
    print(json.dumps(run(*(Path(s) for s in sys.argv[1:])),sort_keys=True,indent=2))
