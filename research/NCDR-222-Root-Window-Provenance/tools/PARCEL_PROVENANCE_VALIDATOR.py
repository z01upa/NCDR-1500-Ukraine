#!/usr/bin/env python3
"""Independent, read-only validator for the NCDR-221 EUZ donor experiment."""
import argparse
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import struct
import zlib

HEADER=114
EUZ="73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e"
DONOR=(2125023,4871537)
DNIPRO=(3504620,4846470)
PIN={
 "index":1770,"entry_offset":42594,"offset":28613989,"packed_size":15641,"raw_size":26370,
 "packed_sha256":"a59cb77c2789569c21e4b21de578cb036359dd19a275f69a8a22f9417ea0df75",
 "raw_sha256":"989a366dc1d53aeaeccfa50941ede1dcc0fe5368fb7dc83293867d8d0733d6dc",
}
def sha(x): return hashlib.sha256(x).hexdigest()
def file_sha(p):
    with p.open("rb") as f:
        h=hashlib.sha256()
        for x in iter(lambda:f.read(1<<20),b""): h.update(x)
    return h.hexdigest()
def contains(b,p): return b[0]<=p[0]<=b[2] and b[1]<=p[1]<=b[3]
def table(path):
    size=path.stat().st_size
    with path.open("rb") as f:
        h=f.read(HEADER)
        if len(h)!=HEADER or not h.startswith(b"(*$SIEMENS&^)"): raise ValueError("bad MP0 header")
        n=int.from_bytes(h[86:90],"little")
        if not n or n!=int.from_bytes(h[112:114],"little") or HEADER+28*n>size:
            raise ValueError("bad MP0 count")
        rows=f.read(24*n)
        tail=f.read(4*n)
        if len(rows)!=24*n or len(tail)!=4*n: raise ValueError("truncated catalog")
    def integer(b): return int.from_bytes(b,"little",signed=True)
    boxes=[tuple(integer(rows[i+j:i+j+4]) for j in (0,4,8,12)) for i in range(0,len(rows),24)]
    if any(a>c or b>d for a,b,c,d in boxes): raise ValueError("invalid catalog rectangle")
    return h,rows,boxes
def row_at(path,rows,i):
    if i not in range(len(rows)//24): raise ValueError("wrong block index")
    at=24*i
    off,raw_n,n=struct.unpack_from("<IHH",rows,at+16)
    if not raw_n or not n or off<HEADER+28*(len(rows)//24) or off+n>path.stat().st_size:
        raise ValueError("bad physical stream extent")
    with path.open("rb") as f:
        f.seek(off)
        packed=f.read(n)
    return dict(index=i,entry_offset=HEADER+at,offset=off,packed_size=n,raw_size=raw_n),packed
def inflate(packed,n):
    d=zlib.decompressobj()
    try: raw=d.decompress(packed,n+1)
    except zlib.error as e: raise ValueError("bad compressed payload") from e
    if len(raw)!=n or not d.eof or d.unconsumed_tail or d.unused_data:
        raise ValueError("bad decoded length or stream boundary")
    return raw
def support(path):
    """Require fixture companion for provenance only; not an OEM dependency claim."""
    cfg=path.with_name("ZONE.CFG")
    if not cfg.is_file(): raise ValueError("missing provenance companion ZONE.CFG")
    fields=cfg.read_bytes().decode("ascii").split()
    if len(fields)!=6 or fields[:3]!=["eu","=","10.1/DB"] or fields[4]!="18207190":
        raise ValueError("wrong donor region companion")
    checksum=file_sha(cfg)
    if checksum!="c6f9e80506cfcad15905ee69b66a47f3085be3810b01d08c7348fff39850ff12":
        raise ValueError("wrong donor companion hash")
    return {"name":cfg.name,"sha256":checksum,"zone_token":fields[0],"disc_tag":fields[4]}
def validate(path,point=DONOR,expected=None,require_companion=True):
    exp=PIN if expected is None else expected
    h,rows,boxes=table(path)
    companion=support(path) if require_companion else {"status":"not checked; explicit option"}
    if not h[48:64].startswith(b"EU44420940.82\x00") or file_sha(path)!=EUZ:
        raise ValueError("wrong donor region or changed MP0")
    matches=[i for i,b in enumerate(boxes) if contains(b,point)]
    if not matches: raise ValueError("coordinate outside catalog coverage")
    if matches!=[exp["index"]]: raise ValueError("wrong or ambiguous catalog block")
    info,packed=row_at(path,rows,matches[0])
    for k,v in info.items():
        if exp[k]!=v: raise ValueError("wrong "+k)
    raw=inflate(packed,info["raw_size"])
    info.update(packed_sha256=sha(packed),raw_sha256=sha(raw))
    for k in ("packed_sha256","raw_sha256"):
        if exp[k]!=info[k]: raise ValueError("wrong "+k)
    return dict(info,source=path.name,file_sha256=EUZ,header_id=h[48:64].split(b"\0")[0].decode(),
                catalog_sha256=sha(rows),bbox_1e5=boxes[matches[0]],coordinate_1e5=point,companion=companion,
                status="INDEPENDENT_READER_VERIFIED"), rows, boxes, raw
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("mp0",type=Path)
    p.add_argument("--point",default="21.25023,48.71537")
    p.add_argument("--standalone",action="store_true",help="verify MP0 only, without checking its adjacent ZONE.CFG")
    a=p.parse_args()
    point=tuple(int((Decimal(x)*100000).to_integral_exact()) for x in a.point.split(","))
    try: result=validate(a.mp0,point,require_companion=not a.standalone)[0]
    except ValueError as e: p.exit(1,f'{e}\n')
    print(json.dumps(result,indent=2))
if __name__=="__main__": main()
