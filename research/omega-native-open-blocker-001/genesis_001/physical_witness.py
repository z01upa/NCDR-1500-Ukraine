"""Create read-only offline labelled witnesses, never a native acceptance assertion."""
from argparse import ArgumentParser
from pathlib import Path
from hashlib import sha256, file_digest
from struct import unpack_from, Struct
import json
import os
import zlib

S=2048
STOCK="0f56bef3998e31d51461ad58baf7f259e242fb40dbbf4c17c8616122b21341dd"
H26="824ec2a50abba48c3657e8c894bba4d16c3dcb765140dad8b2298c7e0130b642"
H26_RECEIPT="aec7b9aeb5aa59c14c19b0ef89fa5035939048646ff53835f449edf15330c440"
SIGNATURE=b"(*$SIEMENS&^)"
ROW=Struct("<4iIHH")

def need(ok, why):
    if not ok:
        raise ValueError(why)

def digest(raw):
    return sha256(raw).hexdigest()

def dual(raw, off, width):
    a=int.from_bytes(raw[off:off+width],"little")
    b=int.from_bytes(raw[off+width:off+2*width],"big")
    need(a==b,"ISO9660 dual-ended field mismatch")
    return a

def record(raw):
    need(34<=len(raw)<=255 and raw[0]==len(raw),"ISO9660 directory record size")
    n=raw[32]
    need(n and 33+n<=len(raw),"ISO9660 record name")
    lba,size=dual(raw,2,4),dual(raw,10,4)
    name=raw[33:33+n].decode("ascii").split(";",1)[0]
    return name,lba,size,raw[25],raw[1],raw[26:28]

class StockISO:
    def __init__(self,file):
        self.fd=file.fileno()
        self.length=os.fstat(self.fd).st_size
        need(file_digest(file,"sha256").hexdigest()==STOCK,"wrong original media revision")
        raw=self.read(16*S,S)
        need(raw[:7]==b"\x01CD001\x01" and dual(raw,128,2)==S,"wrong original descriptor")
        self.root=record(raw[156:156+raw[156]])

    def read(self, start, count):
        need(0<=start<=self.length and 0<=count<=self.length-start,"medium read extent")
        b=os.pread(self.fd,count,start)
        need(len(b)==count,"short offline medium read")
        return b

    def file(self, rec, at=0, n=None):
        _,lba,size,flags,ext_attr,interleave=rec
        need(not ext_attr and interleave==b"\x00\x00" and not flags&0x80,"unsupported extent indirection")
        if n is None:
            n=size-at
        need(0<=at<=size and 0<=n<=size-at,"read exceeds member extent")
        return self.read(lba*S+at,n)

    def entries(self,rec):
        need(rec[3]&2,"not an ISO directory")
        b=self.file(rec)
        done={}
        at=0
        while at<len(b):
            n=b[at]
            if not n:
                at=(at//S+1)*S
                continue
            need((at%S)+n<=S and at+n<=len(b),"directory record straddles sector")
            r=record(b[at:at+n])
            at+=n
            if r[0] in ("\x00","\x01"):
                continue
            need(r[0] not in done,"ambiguous member name")
            done[r[0]]=r
        return done

def decode_parcel(body, raw_count):
    if len(body)==raw_count:
        return "raw",body
    z=zlib.decompressobj()
    plain=z.decompress(body,raw_count+1)
    need(len(plain)==raw_count and z.eof and not z.unconsumed_tail and not z.unused_data,"inexact lab zlib extent")
    need(zlib.adler32(plain)==int.from_bytes(body[-4:],"big"),"wrong Adler trailer")
    return "zlib",plain

def witness(read, filesize, *, lba=None, candidate_indices=()):
    hdr=read(0,114)
    need(hdr[:13]==SIGNATURE,"wrong MP0 signature")
    n=unpack_from("<I",hdr,86)[0]
    n2=unpack_from("<H",hdr,112)[0]
    need(n==n2 and 0<n<=65535 and 114+n*28<=filesize,"invalid MP0 table count")
    table=list(ROW.iter_unpack(read(114,n*ROW.size)))
    need(all(114+n*28<=at and 0<raw and 0<len_ and at+len_<=filesize
             for *_,at,raw,len_ in table),"catalogue extent")
    seams=[i for i in range(n) if (114+i*ROW.size)%S+ROW.size>S]
    tests={}
    for i in sorted(set(candidate_indices)|set(seams[:1])|{0}):
        _,_,_,_,off,raw,size=table[i]
        d=114+i*ROW.size
        body=read(off,size)
        codec,plain=decode_parcel(body,raw)
        prior=(read(off-1,size)!=body if off else False)
        need(prior,"chosen read witness has no shift contrast")
        end=off+size-1
        x=dict(physical_ordinal=i,descriptor_file_offset=d,descriptor_sha256=digest(read(d,ROW.size)),
             descriptor_crosses_sector_boundary=i in seams,file_byte_offset=off,stored_bytes=size,
             logical_bytes=raw,codec=codec,stored_sha256=digest(body),decoded_sha256=digest(plain),
             adler32=f"{zlib.adler32(plain):08x}",shifted_read_rejected=prior)
        if lba is not None:
            x.update(first_media_sector=lba+off//S,last_media_sector=lba+end//S,first_sector_byte=off%S)
        tests[i]=x
    return dict(file_bytes=filesize,header_sha256=digest(hdr),parcel_count=n,
                witnesses=list(tests.values()))

def audit_h26(raw):
    need(digest(raw)==H26_RECEIPT,"unexpected H26 historical receipt")
    d=json.loads(raw)
    need(d["s7_mp0_sha256"]==H26 and d["provider_opened"] is False and
         d["SetDestination"] is False and d["CoLocation"] is False and d["release"]=="NO_GO",
         "unexpected H26 scope")
    return dict(receipt_sha256=H26_RECEIPT,
        decoded_lab_artifact_not_runtime_source=True,
        live_read_observed=False,registration_observed=False,atlas_frame_observed=False,
        gates_3_to_8_advanced=0)

def build(iso,h26_receipt,h26_graph=None):
    with iso.open("rb") as f:
        s=StockISO(f)
        root=s.entries(s.root)
        db=s.entries(root["DB"])
        mp0=db["BNLZ.MP0"]
        same=sorted(k for k,r in db.items() if not r[3]&2 and r[2]>=len(SIGNATURE)
                    and s.file(r,0,len(SIGNATURE))==SIGNATURE)
        need("BNLZ.MP0" in same and len(same)>1,"missing genuine signature-collision control")
        stock=witness(lambda at,n:s.file(mp0,at,n),mp0[2],lba=mp0[1])
    candidate=None
    if h26_graph:
        g=h26_graph.read_bytes()
        need(digest(g)==H26,"wrong author graph revision")
        candidate=witness(lambda at,n:g[at:at+n],len(g),candidate_indices=(39,80))
    return dict(scope="physical offline original and author byte witnesses, not a native run",
                release="NO_GO",original_iso_sha256=STOCK,source_member="DB/BNLZ.MP0",
                original_member_first_sector=mp0[1],signature_collisions=len(same),
                resources_with_same_13_byte_signature=same,original=stock,authored=candidate,
                h26_historical_receipt=audit_h26(h26_receipt.read_bytes()))

def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("original_iso",type=Path)
    p.add_argument("h26_receipt",type=Path)
    p.add_argument("--h26-graph",type=Path)
    a=p.parse_args()
    print(json.dumps(build(a.original_iso,a.h26_receipt,a.h26_graph),sort_keys=True,indent=2))
if __name__=="__main__":
    main()
