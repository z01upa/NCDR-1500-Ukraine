"""Read-only, hash-pinned catalogue of three STT-path address references."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct

IMAGE_SHA="ed2f3546e83130e03e8e8ef713540417e56e4dd7eebd313cba1065408e4d7906"
DECODER_SHA="90f0d80ea6a2f686863de1e908ca66c0f44992645e00e99c90c489750ef7ce2b"
BASE=0x8c1f0000
TOC=17852192
TARGETS=(0x1057fbc,0x1058408,0x00fff1a4)


def scan(path,decoder):
    data=path.read_bytes()
    if sha256(data).hexdigest()!=IMAGE_SHA or sha256(decoder.read_bytes()).hexdigest()!=DECODER_SHA:
        raise ValueError("expected exact reviewed original image and recovery code")
    ce_blocks=runpy.run_path(str(decoder))["ce_blocks"]
    def at(addr,n):
        pos=addr-BASE
        if not 0<=pos<=len(data)-n:
            raise ValueError("section outside original")
        return data[pos:pos+n]
    sections=materialized=0
    matches=[]
    for i in range(154):
        n,e,o,_=struct.unpack_from("<4I",data,TOC+i*32+16)
        name=at(n,80).split(b"\0",1)[0].decode("ascii")
        count=struct.unpack("<H",at(e,2))[0]
        sections+=count
        for j in range(count):
            vs,rva,ps,dp,_,flags=struct.unpack("<6I",at(o+j*24,24))
            if not vs or not ps:
                continue
            raw=at(dp,ps if flags&0x2000 else min(vs,ps))
            if flags&0x2000:
                raw=ce_blocks(raw)[0]
            materialized+=len(raw)
            for target in TARGETS:
                for address in (target,target+0x2000000):
                    needle=struct.pack("<I",address)
                    found=raw.find(needle)
                    while found>=0:
                        if found%4==0:
                            matches.append([name,j,hex(rva+found),hex(address)])
                        found=raw.find(needle,found+1)
    return {"modules":154,"section_descriptors":sections,"materialized_bytes":materialized,
            "aligned_literal_matches":matches,"scope":"not a proof against indirect references"}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("addressed_image",type=Path)
    p.add_argument("recovery_script",type=Path)
    a=p.parse_args()
    print(json.dumps(scan(a.addressed_image,a.recovery_script),indent=2,sort_keys=True))
