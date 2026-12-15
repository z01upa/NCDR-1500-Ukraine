"""Build explicit-field PDX BE candidates; never infer stock identity or opaque fields."""
from __future__ import annotations
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import struct
import zlib

PAGE = 3072
PREFIX = 94
CAT_START = 158
PROFILE = "EXPLICIT_FIELDS_PDX_BE_RESEARCH_ONLY"
LIMIT = 4 * 1024 * 1024
UINT_MAX = (1 << 32) - 1

def require(ok, message):
    if not ok:
        raise ValueError(message)

def ints(values, count, lo=0, hi=UINT_MAX):
    require(isinstance(values, (tuple, list)) and len(values) == count and all(
        type(x) is int and lo <= x <= hi for x in values), f"need {count} bounded integers")
    return tuple(values)

def sz(s, maximum, field):
    require(isinstance(s,str),field+" must be text")
    try:
        b=s.encode("ascii")
    except UnicodeEncodeError as e:
        raise ValueError(field+" requires reviewed ASCII; no guessed codepage") from e
    require(len(b) <= maximum and all(32<=x<127 for x in b),field+" out of ASCII bounds")
    return b+b"\0"

def pack_row(row,bounds):
    need={"name","address","house_raw","city_key","city","phone","x","y","opaque_tail"}
    require(isinstance(row,dict) and set(row)==need,"address row fields must be explicit")
    require(bool(row["name"]),"POI name cannot be empty")
    number,city_key=ints((row["house_raw"],row["city_key"]),2)
    x,y=ints((row["x"],row["y"]),2, -(1<<31), (1<<31)-1)
    xmin,ymin,xmax,ymax=bounds
    require(xmin<=x<=xmax and ymin<=y<=ymax,"POI outside envelope")
    tail=ints(row["opaque_tail"],3)
    body=(sz(row["name"],35,"name")+sz(row["address"],57,"address")+struct.pack(">II",number,city_key)
          +sz(row["city"],35,"city")+sz(row["phone"],19,"phone")+struct.pack(">iiIII",x,y,*tail))
    return body,city_key,x,y

def place(group,directory,body):
    for key in sorted(group):
        pieces=sorted(group[key])
        require(len(body)<LIMIT,"PDX payload exceeds lab limit")
        directory.extend(struct.pack(">III",key,len(pieces),len(body)))
        for piece in pieces:
            require(len(body)+len(piece)<=LIMIT,"PDX payload exceeds lab limit")
            body.extend(piece)

def logical_from_document(doc):
    required={"profile","dataset","format_32","format_64","bounds","word56","categories"}
    require(isinstance(doc,dict) and set(doc)==required and doc["profile"]==PROFILE,
            "explicit research PDX profile and provenance fields required")
    dataset=sz(doc["dataset"],15,"dataset")
    require(dataset!=b"\0","dataset is required")
    leading=sz(doc["format_32"],15,"format_32")
    middle=sz(doc["format_64"],19,"format_64")
    bounds=ints(doc["bounds"],4,-(1<<31),(1<<31)-1)
    xmin,ymin,xmax,ymax=bounds
    dxall,dyall=xmax-xmin,ymax-ymin
    require(0<dxall<1<<31 and 0<dyall<1<<31,"PDX signed geographic span")
    word56,=ints((doc["word56"],),1)
    cats=doc["categories"]
    require(isinstance(cats,list) and 1<=len(cats)<=128,"category limit")
    require(all(isinstance(c,dict) and set(c)=={"id","label","grid_step","mode","points"} for c in cats),
            "category fields must be explicit")
    codes=tuple(ints((c["id"],),1,1,65535)[0] for c in cats)
    require(len(set(codes))==len(codes),"duplicate category ID")
    cat=bytearray()
    i1,i2,d1,d2=bytearray(),bytearray(),bytearray(),bytearray()
    total=0
    for c in sorted(cats,key=lambda c:c["id"]):
        dx,dy=ints(c["grid_step"],2,1,(1<<31)-1)
        nx,ny=dxall//dx+1,dyall//dy+1
        require(nx*ny<=1<<32,"PDX secondary grid cannot fit u32 keys")
        mode,=ints((c["mode"],),1,0,255)
        label=sz(c["label"],35,"category label")
        require(label!=b"\0","empty category label")
        points=c["points"]
        require(isinstance(points,list) and 1<=len(points)<=10000,"bounded nonempty category required")
        total+=len(points)
        require(total<=10000,"point limit")
        city,grid=defaultdict(list),defaultdict(list)
        for point in points:
            raw,city_key,x,y=pack_row(point,bounds)
            city[city_key].append(raw)
            grid[((x-xmin)//dx)*ny+(y-ymin)//dy].append(raw)
        cat.extend(label+struct.pack(">10IB",c["id"],len(points),len(city),len(i1),dx,dy,nx,ny,len(grid),len(i2),mode))
        place(city,i1,d1)
        place(grid,i2,d2)
    i1end=CAT_START+len(cat)
    d1off=i1end+len(i1)
    i2off=d1off+len(d1)
    d2off=i2off+len(i2)
    require(d2off+len(d2)<=LIMIT,"PDX logical size exceeds lab limit")
    header=bytearray(PREFIX)
    header[:7]=b"SIEMENS"
    header[32:32+len(leading)]=leading
    header[48:48+len(dataset)]=dataset
    header[64:64+len(middle)]=middle
    struct.pack_into("<H",header,84,26)
    region=struct.pack(">6i10I",*bounds,dxall,dyall,len(cats),CAT_START,len(i1)//12,i1end,total,
                       d1off,len(i2)//12,i2off,word56,d2off)
    return b"".join((header,region,cat,i1,d1,i2,d2))

def emit(doc):
    payload=logical_from_document(doc)
    pages=[]
    for i in range(0,len(payload),PAGE):
        piece=payload[i:i+PAGE]
        packed=zlib.compress(piece,9)
        if len(packed)==len(piece):
            # Keep the output fully zlib-framed for independent stock-profile
            # inspection. Equal-size compressed data is ambiguous to the OEM.
            packed=next((z for level in (6,1,0) if len(z:=zlib.compress(piece,level))!=len(piece)),None)
            require(packed is not None,"no unambiguous compressed page encoding")
        pages.append(packed)
    offsets=[16+4*(len(pages)+1)]
    for piece in pages:
        offsets.append(offsets[-1]+len(piece))
    out=struct.pack("<4sIII",b"zip\x01",PAGE,len(payload),max(map(len,pages)))
    return out+struct.pack(f"<{len(offsets)}I",*offsets)+b"".join(pages)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("explicit_poi_document",type=Path)
    p.add_argument("output",type=Path)
    args=p.parse_args()
    require(args.output.name.endswith(".NON_DRIVABLE.pdxlab"),"explicit non-hardware extension required")
    with args.explicit_poi_document.open("rb") as source:
        raw=source.read(LIMIT+1)
    require(len(raw)<=LIMIT,"explicit source bound")
    doc=json.loads(raw)
    data=emit(doc)
    with args.output.open("xb") as f:
        f.write(data)
    print(json.dumps({"scope":PROFILE,"source_sha256":sha256(raw).hexdigest(),
                      "file_sha256":sha256(data).hexdigest(),"bytes":len(data),"production_ready":False},
                     indent=2))

if __name__=="__main__":main()
