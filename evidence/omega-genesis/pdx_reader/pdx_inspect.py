"""Bounded independent PDX 0x1a profile inspector; never exports raw stock POI data."""
import argparse
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256, blake2b
import json
from pathlib import Path
from struct import Struct, unpack_from
from src.readers.ncdx_container import MAX_FILE_BYTES, decode_bytes

FIELDS = Struct(">6i10I")
CAT = Struct(">10IB")
INDEX = Struct(">3I")
XY_TAIL = Struct(">iiIII")
INTRA = Struct(">2I")

def require(condition, message):
    if not condition:
        raise ValueError(message)

def inflate(data, max_logical=128 * 1024 * 1024):
    index, logical = decode_bytes(data, max_logical_bytes=max_logical)
    require(index.block_size_bytes == 3072, "PDX ZIP1 cadence")
    return logical, dict(pages=index.block_count, word12_unknown=index.opaque_header_u32_le)

def string(data,p,end):
    require(p < end, "short string")
    q=data.find(b'\0',p,end)
    require(q>=0, "missing NUL")
    return data[p:q],q+1

@dataclass(frozen=True)
class Poi:
    name: bytes
    address: bytes
    number_candidate: int
    city_key: int
    city: bytes
    phone: bytes
    x: int
    y: int
    tail_a: int
    tail_b: int
    tail_c: int

def row(data,p,end):
    name,p=string(data,p,end)
    address,p=string(data,p,end)
    require(p+8<=end, "short address metadata")
    num,city_key=INTRA.unpack_from(data,p)
    city,p=string(data,p+8,end)
    phone,p=string(data,p,end)
    require(p+20<=end, "short POI trailer")
    return Poi(name,address,num,city_key,city,phone,*XY_TAIL.unpack_from(data,p)),p+20

def inspect(data):
    require(len(data)>=158 and data[:16].rstrip(b'\0')==b'SIEMENS' and unpack_from('<H',data,84)==(26,), "PDX type 0x1a")
    xmin,ymin,xmax,ymax,spanx,spany,catalog_n,catalog,i1_n,i1,declared_n,data1,i2_n,i2,unknown,data2=FIELDS.unpack_from(data,94)
    require(spanx==xmax-xmin>0 and spany==ymax-ymin>0, "PDX bounds/span mismatch")
    require(catalog==158 and 0<catalog_n <= (i1-catalog)//42, "PDX catalogue extent")
    require(catalog<i1<data1<i2<data2<len(data), "PDX section order")
    require(i1+12*i1_n==data1 and i2+12*i2_n==data2, "PDX index extent")
    cats=[];p=catalog
    for _ in range(catalog_n):
        label,p=string(data,p,i1)
        require(p+CAT.size<=i1,"short category")
        cats.append(CAT.unpack_from(data,p))
        p+=CAT.size
    require(p==i1,"catalogue does not end at primary directory")
    totals=[]
    prim=Counter()
    for which,(start,stop,end) in enumerate(((i1,data1,i2),(i2,data2,len(data)))):
        indices=list(INDEX.iter_unpack(memoryview(data)[start:stop]))
        require(indices and indices[0][2]==0,"initial row offset")
        expect=0
        checks=Counter()
        for cat,c in enumerate(cats):
            code,rows,count1,rel1,dx,dy,nx,ny,count2,rel2,mode=c
            offset,count=(rel2,count2) if which else (rel1,count1)
            require(offset==expect*12 and expect+count<=len(indices),"category directory extent")
            require(dx and dy and nx and ny,"zero secondary grid dimension")
            if which:checks['non_grid_plus_one_header_categories']+=int(nx!=spanx//dx+1 or ny!=spany//dy+1)
            previous=-1; category_rows=0
            for j in range(expect,expect+count):
                key,n,p=indices[j]
                limit=stop+indices[j+1][2] if j+1<len(indices) else end
                p+=stop
                require(n>0 and stop<=p<limit<=end and n<=(limit-p)//32,"bucket extent/count")
                checks['key_order_nonincreasing']+=key<=previous
                previous=key
                for _ in range(n):
                    a=p
                    try:
                        r,p=row(data,p,limit)
                    except ValueError as e:
                        raise ValueError(f'PDX index={which}, category={cat}, bucket={j}, offset={p}: {e}') from e
                    check_key=((r.x-xmin)//dx)*ny+(r.y-ymin)//dy if which else r.city_key
                    checks['key_mismatches']+=key!=check_key
                    checks['outside_envelope']+=not(xmin<=r.x<=xmax and ymin<=r.y<=ymax)
                    digest=(cat,blake2b(data[a:p],digest_size=16).digest())
                    if which:
                        if prim[digest]:
                            prim[digest]-=1;checks['matched_primary_rows']+=1
                        else:checks['unmatched_primary_rows']+=1
                    else:
                        prim[digest]+=1
                    category_rows+=1
                require(p==limit,f"bucket {which}/{j} under-consumed")
            expect+=count
            checks['rows']+=category_rows
            checks['category_declared_count_diff']+=category_rows!=rows
        require(expect==len(indices),"unused buckets")
        totals.append(dict(sorted(checks.items())))
    result=dict(dataset=data[48:64].rstrip(b'\0').decode('ascii'),
                logical_sha256=sha256(data).hexdigest(),
                bounds=[xmin,ymin,xmax,ymax],category_count=catalog_n,
                primary=dict(index_start=i1,payload_start=data1,buckets=i1_n,
                             header_row_count=declared_n,**totals[0]),
                secondary=dict(index_start=i2,payload_start=data2,buckets=i2_n,
                               unknown_header_word56=unknown,**totals[1]),
                authorization='INDEPENDENT_STOCK_STRUCTURE_NOT_RUNTIME_OR_COMPILER')
    return result

def audit(path):
    with path.open("rb") as source:
        data=source.read(MAX_FILE_BYTES+1)
    require(len(data)<=MAX_FILE_BYTES,"PDX physical size exceeds configured limit")
    logical,meta=inflate(data)
    out=dict(filename=path.name,physical_sha256=sha256(data).hexdigest(),physical_size=len(data),
             logical_size=len(logical),**meta,**inspect(logical))
    mp0=path.with_suffix('.MP0')
    if mp0.is_file():
        with mp0.open('rb') as f: head=f.read(118)
        out["mp0_dataset_match"]=out["dataset"]==head[48:64].rstrip(b'\0').decode('ascii')
    return out

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('pdx',nargs='+',type=Path)
    args=p.parse_args()
    for path in args.pdx:
        print(json.dumps(audit(path),sort_keys=True),flush=True)
