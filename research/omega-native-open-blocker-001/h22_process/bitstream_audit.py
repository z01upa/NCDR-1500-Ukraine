"""Second oracles: libdeflate output and libz Z_TREES symbol-start and EOB boundary coordinates."""
import argparse
import ctypes as c
import json
from pathlib import Path

from author_bitstream import digest, need, open_profile, selected, INPUTS


class ZStream(c.Structure):
    _fields_=[
        ("next_in",c.c_void_p),("avail_in",c.c_uint),("total_in",c.c_ulong),
        ("next_out",c.c_void_p),("avail_out",c.c_uint),("total_out",c.c_ulong),
        ("msg",c.c_void_p),("state",c.c_void_p),("zalloc",c.c_void_p),("zfree",c.c_void_p),
        ("opaque",c.c_void_p),("data_type",c.c_int),("adler",c.c_ulong),("reserved",c.c_ulong),
    ]


def block_coordinates(member, logical):
    z=c.CDLL("libz.so.1")
    pz=c.POINTER(ZStream)
    z.zlibVersion.restype=c.c_char_p
    z.inflateInit2_.argtypes=[pz,c.c_int,c.c_char_p,c.c_int]
    z.inflate.argtypes=[pz,c.c_int]
    z.inflateEnd.argtypes=[pz]
    wire=c.create_string_buffer(member[2:-4])
    out=c.create_string_buffer(logical+1)
    run=ZStream(next_in=c.addressof(wire),avail_in=len(member)-6,
                next_out=c.addressof(out),avail_out=logical+1)
    need(z.inflateInit2_(c.byref(run),-15,z.zlibVersion(),c.sizeof(run))==0,"libz init")
    rows=[]
    starts=[]
    try:
        for _ in range(65):
            result=z.inflate(c.byref(run),6) # Z_TREES
            need(result in (0,1),"unexpected host Z_TREES outcome")
            bit=run.total_in*8-(run.data_type&63)
            if run.data_type&256:
                starts.append(bit)
            if run.data_type&128:
                rows.append((bit,run.total_out,bool(run.data_type&64)))
            if result==1: break
        else: raise ValueError("host Z_TREES budget")
        need(run.total_out==logical and run.total_in==len(member)-6,"host Z_TREES extent")
    finally:
        z.inflateEnd(c.byref(run))
    return starts,rows


def audit(profile,archive,receipt):
    rec=json.loads(receipt.read_text())
    need(rec["profile"]==profile,"receipt belongs to different profile")
    d=c.CDLL("libdeflate.so.0")
    d.libdeflate_alloc_decompressor.restype=c.c_void_p
    d.libdeflate_free_decompressor.argtypes=[c.c_void_p]
    f=d.libdeflate_zlib_decompress_ex
    f.argtypes=[c.c_void_p,c.c_char_p,c.c_size_t,c.c_void_p,c.c_size_t,c.POINTER(c.c_size_t),c.POINTER(c.c_size_t)]
    f.restype=c.c_int
    native={row["resource"]:row for row in rec["controls"]}
    ctx=d.libdeflate_alloc_decompressor()
    need(ctx,"libdeflate init")
    results=[]
    try:
        for row,member,n in selected(*open_profile(archive,profile),profile):
            stock=native[row["resource"]]
            need(stock["packed_sha256"]==digest(member),"retained compressed bytes")
            out=c.create_string_buffer(n)
            used=c.c_size_t()
            extent=c.c_size_t()
            status=f(ctx,member,len(member),out,n,c.byref(used),c.byref(extent))
            need((status,used.value,extent.value)==(0,len(member),n),"libdeflate stream/extent")
            need(digest(out.raw)==stock["output_sha256"],"independent digest")
            starts,host=block_coordinates(member,n)
            need(starts==[b["symbol_bit"] for b in stock["blocks"]],"first symbol bit disagreement")
            stock_blocks=[]
            written=0
            for b in stock["blocks"]:
                written+=b["output_extent"]
                stock_blocks.append((b["end_bit"],written,b["final"]))
            need(host==stock_blocks,"independent BFINAL/end-bit/cumulative output disagreement")
            results.append(row|dict(native_eob_matches_ztrees=host,first_symbol_bits=starts,libdeflate_sha256=digest(out.raw)))
    finally:
        d.libdeflate_free_decompressor(ctx)
    return results


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("profile",choices=INPUTS)
    ap.add_argument("archive",type=Path)
    ap.add_argument("receipt",type=Path)
    print(json.dumps(audit(**vars(ap.parse_args())),sort_keys=True,indent=2))
