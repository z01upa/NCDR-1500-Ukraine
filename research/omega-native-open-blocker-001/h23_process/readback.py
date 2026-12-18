"""Independent host readback for the H23 NO_GO dual resource archive.

Use only locally made lab archives. Format/window checks here are not device
acceptance, and no package is written by this audit.
"""
import argparse
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import struct
from zipfile import ZipFile
import zlib

ENCODING={"MP0": None, "FEA": None, "RD": "logical_bytes_only",
          **{k:"ZIP1" for k in ("CT","CL","CTY","RT","RL")}}

PRODUCER={
    "canonical":("ef7472f0de999997bada42689f8368ea8ea720f4a7f4ff94c9d6572e2f71f858",
                 "a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741",
                 "b5c33848cc1284677ed8aa92a865cf809724907443210173f219526c00eb822f"),
    "alternate":("717250e8b2785cdd14a5c39ead01bbbe49735a3df985757ca3c1391a862d5469",
                 "98a4281cff8fd9785910b580792c10fb77d3a5eb4cf50a6b46815d2450bd61d3",
                 "11ba24e2c0db8a70fd045b29b6a8399bb138a4dd838ce0208dd09ecb6aa802fc"),
}
PHYSICAL_PIN={
    "MP0":"87c596e4690b1cbb1a922623670af3bc8cf8ad735078de79a137a233077990b0",
    "FEA":"941b99c321d788caa78709790bb93cd1deef668b7cf322aec6d77648d072940d",
    "CTY":"9ca79b4ecf9405c38b3b022f9e4469b9bfc4aa1f69b4f9c920360cf4a22dd836",
}
LOGICAL_PIN={
    "CTY":"4705928cf468a44073f344da8a5ac8ddecc243183f3d4a0c0f5becd1fa7a40b3",
    "CL":"e72d4dde0e651eb85d0fe6b5f6408468c043a7a1a91ded3f4f461d94a6773622",
    "CT":"9e2cc79b964b608e3beb01e0a0a81c21a42c835e24a5df952d4512f6d60e3e01",
    "RD":"21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108",
    "RL":"8e4b99e86bafbb0685edcf6b1b6eefc270ee9cae8277873a93900dbf899b9bd7",
    "RT":"c3741dbf8be867e484c1f8b7434a89332248816a54fcb503409f57cc36f45c3e"
}
# type, table row width (RT has nested directories), header record count
TABLE={"CTY":(3,178,2),"CT":(20,14,3),"CL":(19,44,2),
       "RD":(4,60,2976),"RL":(21,61,2976),"RT":(22,None,0)}

def need(ok, why):
    if not ok:
        raise ValueError(why)

def digest(b):
    return sha256(b).hexdigest()

def unzip1(b):
    need(len(b)>=24 and b[:4]==b"zip\1","ZIP1 header")
    page,total,maximum=struct.unpack_from("<III",b,4)
    need(0<page<=65535 and 94<=total<=4*1024*1024,"ZIP1 extent")
    pages=(total+page-1)//page
    need(pages<=4096 and 16+4*(pages+1)<=len(b),"ZIP1 table")
    offsets=struct.unpack_from(f"<{pages+1}I",b,16)
    need(offsets[0]==16+4*(pages+1) and offsets[-1]==len(b),"ZIP1 framing")
    windows=[c-a for a,c in zip(offsets,offsets[1:])]
    need(min(windows)>0 and max(windows)==maximum,"ZIP1 max stored window")
    result=bytearray()
    for i,(a,c) in enumerate(zip(offsets,offsets[1:])):
        n=min(page,total-i*page)
        if c-a==n:
            result.extend(b[a:c])
            continue
        cs=zlib.decompressobj()
        out=cs.decompress(b[a:c],n+1)
        need(len(out)==n and cs.eof and not (cs.unused_data or cs.unconsumed_tail),"ZIP1 compressed window")
        result.extend(out)
    need(len(result)==total,"ZIP1 reassembled extent")
    return bytes(result),dict(pages=pages,block_size=page,max_stored=maximum)

def audit(path,members,profile):
    need(set(members)==set(PHYSICAL_PIN)|set(LOGICAL_PIN),"exact proposed 8 resources required")
    need(len(set(members.values()))==len(members),"resource path reuse")
    results={}
    names={}
    with ZipFile(path) as z:
        listing=z.infolist()
        need(len(listing)<=32,"unexpected outer member count")
        for ent in listing:
            n=ent.filename; parsed=PurePosixPath(n)
            need(n not in names and not parsed.is_absolute() and ".." not in parsed.parts
                 and not ent.is_dir() and ent.file_size<=8*1024*1024,"unexpected path or member extent")
            names[n]=ent
        need(set(members.values())|{"H23-MANIFEST.json","ATTRIBUTION.txt"}==set(names),
             "missing or undeclared outer member")
        def parse_pairs(pairs):
            obj=dict(pairs)
            need(len(obj)==len(pairs),"duplicate manifest key")
            return obj
        m=json.loads(z.read("H23-MANIFEST.json"),object_pairs_hook=parse_pairs)
        need(m["release"]=="NO_GO" and m["drivable"] is False and m["native_accepted"] is False
             and m["iso_created"] is False and m["mp0_plus64_unchanged"] is True,"wrong lab guards")
        ips=m["input_pins"]
        need(set(m["resources"])==set(members) and
             (ips["h22_receipt_sha256"],ips["h22_source_sha256"],ips["h22_ledger_sha256"])==PRODUCER[profile],
             "manifest resource/producer mismatch")
        for k,name in sorted(members.items()):
            b=z.read(name)
            item=dict(path=name,physical_size=len(b),physical_sha256=digest(b))
            if k in PHYSICAL_PIN:
                need(digest(b)==PHYSICAL_PIN[k],k+" physical drift from H6")
            if k in LOGICAL_PIN:
                if b.startswith(b"zip\1"):
                    data,frame=unzip1(b)
                    item.update(encoding="ZIP1",frame=frame)
                else:
                    data=b
                    item.update(encoding="logical_bytes_only")
                need(digest(data)==LOGICAL_PIN[k],k+" independent readback differs from H22")
                kind,width,n=TABLE[k]
                h=struct.unpack_from("<HII",data,84)
                need(h==(kind,n,len(data)),k+" logical header control")
                need(width is None or len(data)==94+n*width,k+" logical body extent")
                need(item["encoding"]==ENCODING[k],k+" wrong H23 envelope type")
                item.update(logical_size=len(data),logical_sha256=digest(data),record_count=n)
            row=m["resources"][k]
            need((row["name"],row["physical_sha256"],row["physical_bytes"],row["logical_sha256"],row["logical_bytes"])==
                 (name,item["physical_sha256"],item["physical_size"],item.get("logical_sha256"),item.get("logical_size")),
                 k+" manifest vs independently read bytes")
            results[k]=item
    return results

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive",type=Path)
    p.add_argument("--profile",choices=tuple(PRODUCER),default="canonical")
    p.add_argument("members",nargs="+",help="explicit TYPE=member_path")
    a=p.parse_args()
    m=dict(x.split("=",1) for x in a.members)
    need(len(m)==len(a.members),"duplicate resource key")
    receipt=dict(scope="independent host readback, not stock media",native_accepted=False,release="NO_GO",
                 profile=a.profile, resources=audit(a.archive,m,a.profile))
    print(json.dumps(receipt,sort_keys=True,indent=2))

if __name__=="__main__":
    main()
