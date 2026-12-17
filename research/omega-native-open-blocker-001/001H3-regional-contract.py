"""001-H3: offline regional data readers; never writes a map or OEM header."""
import argparse
import hashlib
import json
import re
import runpy
import struct
import zlib
from pathlib import Path
from collections import Counter

import numpy as np

H2 = runpy.run_path(str(Path(__file__).with_name("001H2-original-reader.py")))
READ, CAT, RECORDS, BOTH32 = (H2[k] for k in ("read_at", "catalogue", "records", "both32"))
EXT = ("ABC","CTY","CT","CL","RD","RT","RL","IL","IOF","PDX")
OFF = (29,4,21,20,1,23,22,24,25,27)
ROW = struct.Struct("<BIBII")

def sha(data):
    return hashlib.sha256(data).hexdigest()

def zone_modes(data):
    """Interpret the observed 50-digit grammar, not the full OEM scanner."""
    m = re.search(rb" [0-9]{50}(?:\r\n|\n)?$", data)
    if not m or m.start()+29 >= min(len(data),77):
        raise ValueError("unsupported ZONE layout")
    return m.start(), {e:data[m.start()+o]-48 for e,o in zip(EXT,OFF)}

def mode_field_fragment(modes):
    """Sparse authored field representation; no complete configuration writer."""
    if set(modes)!=set(EXT) or any(type(v)!=int or v not in (1,4) for v in modes.values()):
        raise ValueError("unsupported mode fragment")
    return {str(o):str(modes[e]) for e,o in zip(EXT,OFF)}

def abc_fields(data):
    if len(data)<95:
        raise ValueError("short ABC")
    counts=struct.unpack_from("<II",data,86)
    if counts!=(len(data)-94,)*2:
        raise ValueError("unobserved length profile")
    return dict(counts=list(counts), payload_bytes=len(data)-95,
                payload_sha256=sha(data[94:-1]), terminal=data[-1],
                compatibility=data[64:69].decode("ascii"))

def abc_length_fragment(payload, terminal):
    """Two length words for an authored section, including its explicit final byte."""
    if not isinstance(payload,bytes) or not 1<=len(payload)<=254:
        raise ValueError("unsupported fragment")
    if type(terminal)!=int or not 0<=terminal<=255:
        raise ValueError("explicit final byte required")
    return struct.pack("<II",len(payload)+1,len(payload)+1)

def logical(f, start, size, first_only=False):
    h=READ(f,start,min(size,16))
    if h[:4]!=b"zip\x01":
        return READ(f,start,min(size,128) if first_only else size)
    block,raw,largest=struct.unpack_from("<III",h,4)
    if block!=3072 or raw<1 or largest<1:
        raise ValueError("unobserved compression profile")
    n=(raw+block-1)//block
    if 16+4*(n+1)>size:
        raise ValueError("invalid offset extent")
    offs=struct.unpack("<"+"I"*(n+1),READ(f,start+16,4*(n+1)))
    if offs[0]!=16+4*(n+1) or offs[-1]!=size:
        raise ValueError("invalid offset endpoints")
    out=bytearray()
    for i,(a,b) in enumerate(zip(offs,offs[1:])):
        if not 0<b-a<=largest:
            raise ValueError("invalid packed block")
        d=zlib.decompressobj()
        q=d.decompress(READ(f,start+a,b-a),block+1)
        if not d.eof or d.unused_data or d.unconsumed_tail or len(q)!=min(block,raw-i*block):
            raise ValueError("invalid logical block")
        if first_only:
            return q
        out.extend(q)
    return out

def labels(data, step, start, width, allowed):
    """Count bytes in candidate fixed-width name fields, before first NUL."""
    if (len(data)-94)%step:
        raise ValueError("record extent")
    a=np.frombuffer(data,dtype=np.uint8,offset=94).reshape(-1,step)
    count=np.zeros(256,dtype=np.int64)
    for i in range(0,len(a),50000):
        fields=a[i:i+50000,start:start+width]
        mask=np.cumprod(fields!=0,axis=1,dtype=np.uint8).astype(bool)
        count+=np.bincount(fields[mask],minlength=256)
    return dict(rows=len(a),characters=int(count.sum()),
                outside={f"{i:02x}":int(v) for i,v in enumerate(count) if v and i not in allowed})

def tree_root(data, base, payload):
    tag,at,n,start,count=ROW.unpack_from(data,base)
    if base+(at+n)*ROW.size>len(data):
        raise ValueError("root span beyond sample")
    children=[ROW.unpack_from(data,base+j*ROW.size)[0] for j in range(at,at+n)]
    known=[payload.index(c) for c in children if c in payload]
    return dict(children=n,in_payload=len(known),
                subsequence=len(known)==n and known==sorted(known),tag=tag)

def inspect_image(path, full_hash=False):
    with path.open("rb") as f:
        vol,expected,entries=CAT(f)
        if path.stat().st_size!=expected:
            raise ValueError("incomplete ISO")
        db={n:(s,l) for n,s,l,_ in entries}
        pvd=READ(f,16*2048,2048)
        root=RECORDS(f,BOTH32(pvd,158)*2048,BOTH32(pvd,166))
        _,s,l,_=next(r for r in root if r[0]=="CDROM.TOC")
        toc={k.decode().strip():v.decode().strip() for k,v in
             re.findall(rb"^([A-Za-z ]+):[ \t]+([^\r\n]*)",READ(f,s,l),re.M)}
        zone=READ(f,*db["ZONE.CFG"])
        cursor,modes=zone_modes(zone)
        abcname=next(n for n in db if n.endswith(".ABC"))
        abc=READ(f,*db[abcname])
        stem=abcname.split(".")[0]
        payload=abc[94:-1]
        marker=stem+toc["Version"].replace(".","",2)
        names={e:stem+("Z" if m==1 else "")+"."+e for e,m in modes.items()}
        storage=sum(n in db and ((READ(f,db[n][0],4)==b"zip\x01")== (modes[e]==1)) for e,n in names.items())
        resources={}
        for name,(s,l) in db.items():
            if name=="ZONE.CFG":
                continue
            h=logical(f,s,l,True)[:128]
            resources[name.rsplit(".",1)[-1]]=dict(marker=marker.encode() in h,
                versions=[x.decode() for x in re.findall(rb"4\.4\.[0-9]",h)])
        city=logical(f,*db[names["CT"]])
        n=struct.unpack_from("<I",city,86)[0]
        if len(city)!=94+n*ROW.size:
            raise ValueError("CT extent")
        ctchars=Counter(city[94::ROW.size])
        ct_outside={f"{k:02x}":v for k,v in ctchars.items() if k not in payload and k not in (0,42)}
        roots={"CT":tree_root(city,94,payload),
               "RT":tree_root(logical(f,*db[names["RT"]],True),106,payload)}
        stats={}
        for ext,step,at,width in (("CL",44,4,36),("RD",60,24,36),("RL",61,7,46)):
            stats[ext]=labels(logical(f,*db[names[ext]]),step,at,width,set(payload))
        result=dict(volume=vol,iso_bytes=expected,zone_cursor=cursor,modes=modes,
                    names_match=sum(n in db for n in names.values()),storage_match=storage,
                    abc=abc_fields(abc),toc_version=toc["Version"],resources=resources,
                    ct_rows=n,ct_outside=ct_outside,roots=roots,labels=stats,
                    DBVersion=None,native_accepted=False,release="NO_GO")
        if full_hash:
            f.seek(0)
            result["iso_sha256"]=hashlib.file_digest(f,"sha256").hexdigest()
        return result

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("iso",nargs="+",type=Path)
    p.add_argument("--full-hash",action="store_true")
    a=p.parse_args()
    print(json.dumps([inspect_image(x,a.full_hash) for x in a.iso],indent=2))
