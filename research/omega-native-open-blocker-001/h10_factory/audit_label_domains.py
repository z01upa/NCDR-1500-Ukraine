"""Stream original city and road records across physical pages; aggregate only."""
from hashlib import file_digest
import json,sys,zlib
from pathlib import Path
from struct import unpack_from
from audit_original_headers import ISOS, directory, entry, need, read

SLOTS={"CTY":(178,34,70),"CL":(44,4,40),"RL":(61,7,53),"RD":(60,24,60)}

def pages(f,ext):
    pos,size=ext
    h=read(f,pos,min(size,16))
    if h[:4]!=b"zip\1":
        for o in range(0,size,1048576):
            yield read(f,pos+o,min(1048576,size-o))
        return
    page,total,_=unpack_from("<III",h,4)
    need(114<=page<=65536 and 94<=total<=512*1024*1024,"invalid lengths")
    n=(total+page-1)//page
    offs=unpack_from(f"<{n+1}I",read(f,pos+16,4*(n+1)))
    need(offs[0]==16+4*(n+1) and offs[-1]==size,"invalid ZIP1 index")
    for i,(a,b) in enumerate(zip(offs,offs[1:])):
        need(0<a<b<=size and b-a<=page*2,"invalid page")
        raw=read(f,pos+a,b-a)
        expected=min(page,total-i*page)
        if len(raw)!=expected:
            dz=zlib.decompressobj()
            raw=dz.decompress(raw,expected+1)
            need(dz.eof and not dz.unused_data and not dz.unconsumed_tail,"invalid zlib page")
        need(len(raw)==expected,"wrong page size")
        yield raw

def rows(f,ext,step):
    stream=pages(f,ext)
    first=next(stream)
    need(len(first)>=94,"missing record header")
    count=unpack_from("<I",first,86)[0]
    rest=first[94:]
    n=0
    while True:
        end=(len(rest)//step)*step
        for i in range(0,end,step):
            yield rest[i:i+step]
            n+=1
        chunk=next(stream,None)
        if chunk is None:break
        rest=rest[end:]+chunk
    need(len(rest)==end and count==n,"bad record extent")

def audit(code,path):
    with Path(path).open("rb") as f:
        need(file_digest(f,"sha256").hexdigest()==ISOS[code],"wrong disc")
        pvd=read(f,32768,2048)
        db=directory(f,directory(f,entry(pvd[156:]))["DB"])
        files={n.rsplit(".",1)[-1]:ext for n,ext in db.items()}
        abc=read(f,*files["ABC"])
        table=set(abc[94:-1]); result={}
        for kind,(step,a,b) in SLOTS.items():
            count=exceptions=internal=0
            residuals=set()
            for row in rows(f,files[kind],step):
                name=row[a:b].split(b"\0",1)[0]
                residual=set(name)-table
                exceptions+=bool(residual)
                count+=1
                residuals.update(residual)
                internal+=bool(residual) and all(x not in residual for x in name[:1]+name[-1:])
            result[kind]={"rows":count,"outside_repertoire":exceptions,"internal_exceptions":internal,
                          "residual_bytes":sorted(residuals)}
        return result

if __name__=="__main__":
    args=dict(x.split("=",1) for x in sys.argv[1:])
    need(set(args)==set(ISOS) and len(sys.argv)==9,"supply eight original ID=/path arguments")
    print(json.dumps({k:audit(k,p) for k,p in sorted(args.items())},indent=2,sort_keys=True))
