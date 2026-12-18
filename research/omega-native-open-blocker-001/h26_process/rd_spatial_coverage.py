"""Independent all-RD coverage and directory-pruning audit for a local H26 MP0.

No file writer, on-device behavior, provider, native lookup, or route is claimed.
"""
from argparse import ArgumentParser
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import json
import struct
import zlib

DIRECTORY=struct.Struct("<4iIHH")
RECORD=struct.Struct("<HBI")
RD_PIN="21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108"

def need(ok,message):
    if not ok:
        raise ValueError(message)

def digest(data):
    return sha256(data).hexdigest()

def hits(a,b):
    return max(a[0],b[0])<=min(a[2],b[2]) and max(a[1],b[1])<=min(a[3],b[3])

def bbox(boxes):
    return tuple((min if i<2 else max)(b[i] for b in boxes) for i in range(4))

def traversed(boxes,root,query):
    out=[]
    def visit(i,k,window):
        if i>=len(boxes) or not hits(window,query):
            return
        row=boxes[i]
        if hits(row,query):
            out.append(i)
        left,right=list(window),list(window)
        (right if k<2 else left)[k]=row[k]
        visit(2*i+1,(k+1)%4,left)
        visit(2*i+2,(k+1)%4,right)
    visit(0,0,root)
    return out

def parse(mp0):
    need(mp0[:18]==b"(*$SIEMENS&^)NO_GO" and len(mp0)>=114,"not lab MP0")
    n=struct.unpack_from("<I",mp0,86)[0]
    begin=114+28*n
    need(0<n<=65535 and begin<len(mp0) and struct.unpack_from("<H",mp0,112)[0]==n,
         "MP0 directory size")
    need(not any(mp0[114+24*n:begin]),"non-lab auxiliary directory")
    roles=defaultdict(set)
    counts=defaultdict(int)
    box_list=[]
    off=begin
    for p,(x,y,u,v,at,logical,stored) in enumerate(DIRECTORY.iter_unpack(mp0[114:114+24*n])):
        box_list.append((x,y,u,v))
        need(x<=u and y<=v and at==off and 46<=logical<=65535 and stored>0 and at+stored<=len(mp0),
             "MP0 extent or box")
        stream=mp0[at:at+stored]
        if stored==logical:
            raw=stream
        else:
            z=zlib.decompressobj()
            raw=z.decompress(stream,logical+1)
            need(z.eof and not z.unused_data and not z.unconsumed_tail,"MP0 framing")
        need(len(raw)==logical,"decoded declared size mismatch")
        off+=stored
        pairs=[struct.unpack_from("<HH",raw,k*4) for k in range(11)]
        offsets=[v[0] for v in pairs]
        need(offsets[0]==46 and offsets==sorted(offsets) and offsets[-1]==len(raw)
             and not struct.unpack_from("<H",raw,44)[0],"lab parcel directory")
        (s7,num),(s8,n8),(s9,n9),(s10,n10)=pairs[7:]
        need(s8-s7==7*num and s8==s9==s10 and not (n8 or n9 or n10),"mixed numeric S8/S9/S10")
        unique=set()
        for edge,tag,rd in RECORD.iter_unpack(raw[s7:s8]):
            need(not tag and edge<min(pairs[5][1],4096) and edge not in unique,"S7 ordinal or tag")
            unique.add(edge)
            roles[rd].add(p)
            counts[rd]+=1
    root=struct.unpack_from("<4i",mp0,94)
    need(off==len(mp0) and bbox(box_list)==root,"root bounds/EOF")
    return box_list,root,roles,counts

def verify(mp0,rd):
    need(digest(rd)==RD_PIN,"noncanonical RD bytes, mixed revision")
    n=struct.unpack_from("<I",rd,86)[0]
    need(len(rd)==94+60*n,"RD count")
    boxes,root,roles,counts=parse(mp0)
    need(set(roles)==set(range(n)),"unexpected RD coverage")
    search_sizes=[]
    missed_associations=[]
    for k in range(n):
        x,y,dx,dy=struct.unpack_from("<4i",rd,94+60*k+8)
        query=(x,y,x+dx,y+dy)
        need(dx>=0 and dy>=0,"invalid RD extent")
        direct={i for i,b in enumerate(boxes) if hits(b,query)}
        found=traversed(boxes,root,query)
        need(direct==set(found) and len(found)==len(direct),"native-style pruned directory drops candidate")
        absent=roles[k]-direct
        if absent:
            missed_associations.append(k)
        search_sizes.append(len(found))
    need(not missed_associations,"RD bounds fail to cover graph associations")
    return dict(schema="h26-rd-spatial-coverage-v1", mp0_sha256=digest(mp0), rd_sha256=RD_PIN,
        parcels=len(boxes), rd_entries=n, s7_rows=sum(counts.values()),
        all_rd_owner_parcels_reachable_by_rd_extent=True,
        all_closed_box_hits_agree_with_pruned_directory=True,
        viewport_hit_count_max=max(search_sizes), viewport_hit_count_total=sum(search_sizes),
        kosmichna_rd_parcel_count=len(roles[1106]), scope="independent static all-RD lab check",
        native_accepted=False,release="NO_GO")

if __name__=="__main__":
    cli=ArgumentParser(description=__doc__)
    cli.add_argument("mp0",type=Path); cli.add_argument("rd",type=Path)
    a=cli.parse_args()
    print(json.dumps(verify(a.mp0.read_bytes(),a.rd.read_bytes()),sort_keys=True,indent=2))
