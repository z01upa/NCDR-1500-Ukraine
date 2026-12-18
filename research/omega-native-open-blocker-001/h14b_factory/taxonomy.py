"""Read-only mode-3 FEA taxonomy and per-slot census; no OEM bytes emitted."""
import argparse
from collections import Counter, defaultdict
from hashlib import file_digest, sha256
import json
from pathlib import Path
import struct

from cell_open import unpack_cell
from map_open import ISOS, as_reader, directory, entry, fea, need, read

SLOT_BITS=((1,2,4,8),(1,2,4),(1,2),(1,2,4,8))
RECORD=struct.Struct(">BBHiiiB")
POINT=struct.Struct(">ii")
ROW=struct.Struct(">IIHI")


def raw_records(cell,count):
    pos=0
    for _ in range(count):
        need(pos<=len(cell)-17,"short feature header")
        kind,flags,sub,points,x,y,mask=RECORD.unpack_from(cell,pos)
        need(0<=points<=100000,"impossible point count")
        k=cell.find(b"\0",pos+17,min(pos+52,len(cell)))
        s=k+1 if k>=0 else pos+52
        need(s<=len(cell),"short label")
        z=s+(8*points if kind==195 else 4+4*points)
        need(s<=z<=len(cell),"short geometry")
        yield kind,flags,sub,points,x,y,mask,pos,s,z
        pos=z
    need(pos==len(cell),"trailing feature bytes")


def cells(data, desc):
    nx,ny=desc["grid"]
    base=desc["directory_offset"]
    for i in range(nx*ny):
        a,n,c,z=ROW.unpack_from(data,base+10*i)
        if n==0:
            need(z==a and c==0,"bad empty cell")
            continue
        need(z>a and c>0,"bad nonempty cell")
        yield i,a,z,unpack_cell(data[a:z],n),c


def from_iso(k,p):
    with Path(p).open("rb") as f:
        need(file_digest(f,"sha256").hexdigest()==ISOS[k],"wrong ISO edition")
        db=directory(f,directory(f,entry(read(f,32768,2048)[156:]))["DB"])
        [(a,n)]=[span for name,span in db.items() if name.endswith(".FEA")]
        mode=read(f,*db["ZONE.CFG"]).split()[-1][15]-ord("0")
        need(mode==3,"unexpected FEA mode")
        return read(f,a,n)


def level_counts(blob,level,desc):
    kinds=defaultdict(Counter)
    variants=defaultdict(set)
    coverage=[0]*len(SLOT_BITS[level])
    count=0
    inactive=Counter()
    examples={}
    for i,a,z,plain,n in cells(blob,desc):
        for kind,flags,sub,np,x,y,mask,start,s,end in raw_records(plain,n):
            key=kind,mask
            kinds[kind][mask]+=1
            variants[kind].add((flags,sub))
            if not any(mask&bit for bit in SLOT_BITS[level]):
                inactive[kind]+=1
            for j,bit in enumerate(SLOT_BITS[level]):
                if mask&bit:
                    coverage[j]+=1
            if key not in examples:
                examples[key]={"cell":i,"record_offset":start,"raw_record_sha256":sha256(plain[start:end]).hexdigest(),
                               "points":np,"stored_bytes":z-a,"cell_decoded_bytes":len(plain)}
            count+=1
    return {"record_count":count,
            "kind_masks":{str(k):{str(m):n for m,n in sorted(v.items())}
                          for k,v in sorted(kinds.items())},
            "flag_subtype_pair_counts":{str(k):len(v) for k,v in sorted(variants.items())},
            "coverage_by_slot":coverage,"inactive_in_level":dict(inactive),"representatives":
                {f"{k}/{m}":v for (k,m),v in sorted(examples.items())}}


def census(k,p):
    blob=from_iso(k,p)
    desc=fea(as_reader(blob),len(blob))["levels"]
    reports=[]
    for i,l in enumerate(desc):
        rep=level_counts(blob,i,l)
        rep["pitch"]=l["pitch"]
        rep["processing_selector_32"]=struct.unpack_from(">I",blob,100+76*i+32)[0]
        reports.append(rep)
    return reports


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--original",action="append",required=True)
    a=p.parse_args()
    out={}
    for item in a.original:
        k,path=item.split("=",1)
        need(k not in out,"duplicate edition")
        out[k]=census(k,path)
    print(json.dumps({"release":"NO_GO","native_display":False,"originals":out},indent=2,sort_keys=True))


if __name__=="__main__":
    main()
