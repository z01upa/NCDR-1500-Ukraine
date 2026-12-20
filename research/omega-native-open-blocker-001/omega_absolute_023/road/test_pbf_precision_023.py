"""Independent check that every OSMData block's declared scale fits index-v1 E7 / seconds.

Only inspects block framing and PrimitiveBlock options; objects are decoded by libosmium.
Rejects other compressions for this evidence profile. Does not assert graph closure.
"""
import argparse,collections,hashlib,json,struct,zlib
from pathlib import Path

def vint(raw,p):
    v=0
    for s in range(0,70,7):
        if p>=len(raw):raise ValueError("partial varint")
        c=raw[p];p+=1;v|=(c&127)<<s
        if not c&128:
            if v>(1<<64)-1:raise ValueError("varint overflow")
            return v,p
    raise ValueError("overlong varint")

def fields(raw):
    raw=memoryview(raw);p=0
    while p<len(raw):
        tag,p=vint(raw,p);field,wire=tag>>3,tag&7
        if not field:raise ValueError("bad field")
        if wire==0:v,p=vint(raw,p)
        elif wire in (1,2,5):
            if wire==2:n,p=vint(raw,p)
            else:n=8 if wire==1 else 4
            if n>len(raw)-p:raise ValueError("overrun")
            v=raw[p:p+n];p+=n
        else:raise ValueError("unsupported wire type")
        yield field,v

def qualify_file(path,expected_sha256):
    h=hashlib.sha256();scales=collections.Counter();first=True;nbytes=0;blocks=0
    with Path(path).open("rb") as f:
        def read(n):
            nonlocal nbytes
            b=f.read(n)
            if len(b)!=n:raise ValueError("truncated frame")
            h.update(b);nbytes+=n;return b
        while True:
            sz=f.read(4)
            if not sz:break
            if len(sz)!=4:raise ValueError("partial block header")
            h.update(sz);nbytes+=4;n=struct.unpack(">I",sz)[0]
            if not 0<n<=65536:raise ValueError("invalid block header length")
            header=dict(fields(read(n)));kind=bytes(header[1]);size=header[3]
            if not 0<size<=32*1024**2:raise ValueError("invalid blob size")
            blob=dict(fields(read(size)))
            if first and kind!=b"OSMHeader":raise ValueError("missing OSMHeader")
            if (not first) and kind!=b"OSMData":raise ValueError("unexpected block")
            first=False
            if kind!=b"OSMData":continue
            if 1 in blob and not any(i>=3 for i in blob):raw=blob[1]
            elif 3 in blob and not any(i==1 or i>=4 for i in blob):
                plain=blob[2]
                if not 0<plain<=32*1024**2:raise ValueError("invalid raw size")
                z=zlib.decompressobj();raw=z.decompress(blob[3],plain+1)
                if len(raw)!=plain or not z.eof or z.unused_data or z.unconsumed_tail:raise ValueError("zlib size mismatch")
            else:raise ValueError("qualification supports standard raw/zlib blobs only")
            opts={i:v for i,v in fields(raw) if i in (17,18,19,20)}
            g,d=opts.get(17,100),opts.get(18,1000);lat=opts.get(19,0);lon=opts.get(20,0)
            if lat>>63:lat-=1<<64
            if lon>>63:lon-=1<<64
            if g<=0 or d<=0 or g%100 or lat%100 or lon%100 or d%1000:raise ValueError("cannot prove exact E7/seconds for this source")
            scales[(g,d,lat,lon)]+=1;blocks+=1
    if h.hexdigest()!=expected_sha256 or not blocks: raise ValueError("wrong or empty source")
    return dict(source_sha256=h.hexdigest(),size_bytes=nbytes,data_blocks=blocks,
                scale_counts=[dict(granularity_nanodegrees=g,timestamp_granularity_ms=d,latitude_offset_nanodegrees=la,
                                  longitude_offset_nanodegrees=lo,count=count) for (g,d,la,lo),count in sorted(scales.items())],
                coordinate_e7_and_integral_seconds_proved_for_declared_scales=True)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("file",type=Path);p.add_argument("sha256");a=p.parse_args()
    print(json.dumps(qualify_file(a.file,a.sha256),sort_keys=True,indent=2))

