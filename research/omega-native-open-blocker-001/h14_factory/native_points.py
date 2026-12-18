"""Replay the stock type-20 point decoder on detached, actual FEA geometry."""
from collections import Counter
from hashlib import sha256
import argparse
import json
from pathlib import Path
import struct

from cell_open import ROM_TEXT, unpack_cell
from map_open import ISOS, directory, entry, need, profile, read
from replay_selector import public_vm

BASE=0xfd1000
POINTS=0x17000000
STRUCTURE=0x11000000
INPUT=0x10000000
DUP=(-18000000,-18000000)


def decode_native(vm_class, binary):
    need(sha256(binary).hexdigest()==ROM_TEXT,"wrong NavigationRem .text")
    class Native(vm_class):
        def read(self,a,n):
            if BASE <= a <= BASE+len(binary)-n:
                return binary[a-BASE:a-BASE+n]
            return super().read(a,n)
    vm=Native(binary)

    def run(encoded,count):
        need(2<=count<=65535 and len(encoded)==4+4*count,"type-20 geometry span")
        def initial(v):
            v.put(STRUCTURE+4,struct.pack("<I",count))
        vm.run(encoded,entry=0x1013718,abi={"r4":INPUT,"r5":STRUCTURE,"r6":POINTS},
               setup=initial,allowed=(0x1013718,0x1013886),budget=2048+120*count)
        return tuple(struct.iter_unpack("<ii",vm.read(POINTS,8*count))),struct.unpack(
            "<4i",vm.read(STRUCTURE+0x34,16))
    return run


def geometry_rows(plain, count):
    p=0
    for _ in range(count):
        need(p+17<=len(plain),"short record header")
        kind,_f,_sub,vertices=struct.unpack_from(">BBHi",plain,p)
        need(2<=vertices<=65535,"unsupported point count")
        label=p+17
        k=plain.find(b"\0",label,label+35)
        begin=k+1 if k>=0 else label+35
        end=begin+(8*vertices if kind==195 else 4+4*vertices)
        need(end<=len(plain),"truncated geometry")
        if kind==20:
            yield plain[begin:end],vertices
        p=end
    need(p==len(plain),"invalid decoded cell length")


def independent(encoded, count):
    coordinates=[struct.unpack_from(">ii",encoded)]
    for dx,dy in struct.iter_unpack(">hh",encoded[8:]):
        x,y=coordinates[-1]
        q=(x+dx,y+dy)
        need(all(-2**31<=v<2**31 for v in q),"coordinate overflow")
        coordinates.append(q)
    need(len(coordinates)==count,"wrong point count")
    p=[coordinates[0]]
    for i in range(1,count-1):
        q=coordinates[i]
        # The stock point buffer uses a sentinel for certain intermediate
        # duplicate positions; cumulative relative coordinates are not changed.
        duplicate=q==coordinates[i-1]
        adjacent_groups=(i>=2 and coordinates[i-2]==coordinates[i-1] and q==coordinates[i+1])
        p.append(DUP if duplicate or adjacent_groups else q)
    p.append(coordinates[-1])
    survivors=[q for q in p if q!=DUP]
    need(survivors and DUP not in coordinates,"sentinel collision")
    x,y=zip(*survivors)
    return tuple(p),(min(x),min(y),max(x),max(y))


def samples(blob, checker):
    links=[]
    for l in range(4):
        d=100+76*l
        nx,ny=struct.unpack_from(">II",blob,d+24)
        c,=struct.unpack_from(">I",blob,d+72)
        cells=[]; counter=Counter(); candidates=[]
        for i in range(nx*ny):
            a,n,k,z=struct.unpack_from(">IIHI",blob,c+10*i)
            if n:
                candidates.append((i,a,n,k,z))
        # Examine first, middle, last and both sides of row/column boundaries
        # when occupied; no more than twelve cells per level for author input.
        take={0,len(candidates)-1,len(candidates)//2}
        for ix,(i,a,n,k,z) in enumerate(candidates):
            if i%nx in (0,nx-1) and len(take)<12:
                take.add(ix)
        for ix in sorted(take):
            if not candidates:
                break
            i,a,n,k,z=candidates[ix]
            plain=unpack_cell(blob[a:z],n)
            rows=list(geometry_rows(plain,k))
            if not rows:
                continue
            for packed,vertices in rows[:32]:
                got=checker(packed,vertices)
                want=independent(packed,vertices)
                need(got==want,"stock type-20 decode differs from host")
                counter.update(records=1,points=vertices,omitted=got[0].count(DUP),
                               compressed=int(z-a!=n))
            cells.append(i)
        links.append({"cell_ids":cells,**counter})
    return links


def original_samples(path, checker):
    with path.open("rb") as f:
        need(sha256_file(f)==ISOS["7184"],"not pinned BeNeLux")
        db=directory(f,directory(f,entry(read(f,32768,2048)[156:]))["DB"])
        [(a,n)]=[span for name,span in db.items() if name.endswith(".FEA")]
        blob=read(f,a,n)
    d=100
    nx,ny=struct.unpack_from(">II",blob,d+24)
    start,=struct.unpack_from(">I",blob,d+72)
    counter=Counter()
    for i in range(nx*ny):
        a,n,k,z=struct.unpack_from(">IIHI",blob,start+10*i)
        if n:
            plain=unpack_cell(blob[a:z],n)
            for packed,vertices in geometry_rows(plain,k):
                need(checker(packed,vertices)==independent(packed,vertices),"BeNeLux point mismatch")
                counter.update(records=1,points=vertices,compressed=int(z-a!=n))
    return dict(counter)


def sha256_file(f):
    from hashlib import file_digest
    return file_digest(f,"sha256").hexdigest()


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--vm",type=Path,required=True)
    p.add_argument("--text",type=Path,required=True)
    p.add_argument("--benelux",type=Path)
    p.add_argument("--profile",action="append",default=[])
    a=p.parse_args()
    checker=decode_native(public_vm(a.vm),a.text.read_bytes())
    reports={}
    if a.benelux:
        reports["7184"]=original_samples(a.benelux,checker)
    for item in a.profile:
        k,zipname=item.split("=",1)
        _,blob=profile(k,Path(zipname))
        reports[k]=samples(blob,checker)
    cases=(
        [(100,200),(100,200),(-100,400)],
        [(0,4),(0,4),(7,14),(7,14),(20,28)],
        [(-200,100),(-210,200),(-255,-40),(5,-60)],
    )
    for coords in cases:
        payload=struct.pack(">ii",*coords[0])+b"".join(
            struct.pack(">hh",x-X,y-Y) for (X,Y),(x,y) in zip(coords,coords[1:]))
        need(checker(payload,len(coords))==independent(payload,len(coords)),"synthetic mismatch")
    print(json.dumps({"release":"NO_GO","submitted_to_display":False,
          "boundary":"stock point decoder with caller-owned output buffer; no file manager/renderer",
          "synthetics":len(cases),"reports":reports},indent=2,sort_keys=True))


if __name__=="__main__":
    main()
