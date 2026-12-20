"""Independent OMEGA017 reader for the deliberately disabled six-resource pack.

The reader does not import the compiler, use writer offsets, or look for an
OEM prefix. It checks road lineage, named physical edges, both PDX indices,
directed corners, and the ordinary typed address rows in the exact page bytes.
"""
from __future__ import annotations

import hashlib
import importlib
import json
from pathlib import Path
import re
import struct
import sys
import zlib

HEADER = 94
LIMIT = 1 << 20
SCHEMA = "omega017-named-road-resource-pack-v1"
ROAD = Path(__file__).resolve().parents[1] / "road"
FILES = {
    "PDX":"PDX.NON_DRIVABLE.zip1", "CTY":"CTY.NON_DRIVABLE.logical",
    "RD":"RD.NON_DRIVABLE.logical", "TYP":"TYP.NON_DRIVABLE.zip1",
    "IOF":"IOF.NON_DRIVABLE.zip1", "IL":"IL.NON_DRIVABLE.zip1",
}
INTENT = "ATTESTATIONS.json"
RECEIPT = "RECEIPT.json"
INTENT_SHA = "1c859cb47cc059be98cf465a324f55c9086b2630b2e633af51798b3574611cd4"
KINDS = {"CTY":3, "RD":4, "TYP":1, "IOF":21, "IL":20}
FENCE = "NON-DRIVABLE"


def need(value, detail):
    if not value:
        raise ValueError(detail)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(obj):
    return (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False)+"\n").encode("ascii")


def parse(raw):
    def unique(pairs):
        table = {}
        for k,v in pairs:
            need(k not in table, "duplicate JSON key")
            table[k] = v
        return table
    return json.loads(raw, object_pairs_hook=unique, parse_constant=lambda _:
                      (_ for _ in ()).throw(ValueError("nonfinite JSON")))


def bounded(path):
    need(path.is_file() and not path.is_symlink(), "not a regular pack member")
    n = path.stat().st_size
    need(0 < n <= LIMIT, "pack member size")
    raw = path.read_bytes()
    need(len(raw)==n, "pack member changed while reading")
    return raw


def common_prefix(road):
    revision, edition = (road[k] for k in ("revision_sha256","edition_sha256"))
    need(all(type(x) is str and re.fullmatch(r"[0-9a-f]{64}",x) for x in (revision,edition)),
         "full Road017 edition and physical revision required")
    values = (FENCE,"FICT-MAP017","G"+revision[:13],"E"+edition[:13],"NO-OEM-VERSION")
    prefix=b"".join(v.encode("ascii").ljust(16,b"\0") for v in values)+bytes(4)
    need(road.get("common_prefix",prefix)==prefix,"road prefix disagrees with full edition")
    return prefix


def open_road(path):
    # Import the sibling campaign library, not a matching module from cwd.
    root = str(ROAD)
    if root not in sys.path:
        sys.path.insert(0,root)
    reader = importlib.import_module("road_readback_017")
    need(Path(reader.__file__).resolve().parent==ROAD,"wrong sibling road reader")
    return reader.open_layout(path)


def named_graph(road):
    """Recheck actual page S4/S5/S7/S8 against verified road source ownership."""
    pages,vertices,spans = road["pages"],{},{}
    edges = {}
    roads = road["roads"]
    need(type(roads) is list and 1<=len(roads)<=48,"missing fictional RD declaration")
    names, ids = {}, {}
    for i,x in enumerate(roads):
        stem,suffix=x["stem"],x["suffix"]
        need(x["rd"]==i and type(x["rd"]) is int and x["street_id"] not in ids.values()
             and re.fullmatch(r"[A-Z0-9 ]{1,36}",stem)
             and re.fullmatch(r"[A-Z0-9 ]{0,41}",suffix), "noncanonical RD/TYP declaration")
        name=stem+(" "+suffix if suffix else "")
        need(len(name)<=45 and name not in names.values(), "ambiguous or unproved name truncation")
        names[i],ids[i]=name,x["street_id"]
    need(type(pages) is dict and 1<=len(pages)<=16,"bounded physical road pages required")
    for row in road["owners"]:
        key,p,l = (row[k] for k in ("s5_key","parcel","ordinal"))
        need(type(key) is int and p in pages and key==p*4096+l and 0<=l<4096
             and key not in edges and row["rd"] in names and row["street_id"]==ids[row["rd"]],
             "ambiguous typed S5 owner")
        edges[key] = row

    for p,raw in sorted(pages.items()):
        need(type(p) is int and 0<=p<65535 and type(raw) is bytes and 46<=len(raw)<=16384,
             "outside bounded decoded road format")
        a4,n4,a5,n5,e5=struct.unpack_from("<HHHHH",raw,16)
        a7,n7,a8,n8,a9,n9,a10,n10=struct.unpack_from("<8H",raw,28)
        need(46<=a4<=a5<=e5<=a7<=a8<=a9==a10==len(raw)
             and not n9 and not n10 and a5-a4==10*n4 and e5-a5==14*n5
             and a8-a7==7*n7 and n5==n7<4096 and a9-a8==11*n8,
             "unsupported road sections or extent")
        named={}
        for k,t,rd in struct.iter_unpack("<HBI",raw[a7:a8]):
            need(not t and k<n5 and k not in named and rd in names,"ambiguous or invalid on-wire S7")
            named[k]=rd
        for k,(f,_,_,_,h0,h1,m) in enumerate(struct.iter_unpack("<HHBBHHI",raw[a5:e5])):
            own=edges.get(p*4096+k)
            need(own is not None and named[k]==own["rd"] and m==own["metric"],"S5/S7 disagrees with graph")
            for side,(h,end) in enumerate(zip((h0,h1),own["ends"],strict=True)):
                ext=bool(f&(0x1000<<side))
                need(end["ordinal"]==h and end["foreign"] is ext and end["side"]==side,
                     "different physical orientation or typed end")
                if not ext:
                    hkey=p*4096+h
                    item=vertices.setdefault(hkey,{"rd":set(),"keys":set(),"node":end["node"],"xyz":tuple(end["typed_xyz"])})
                    need(item["node"]==end["node"] and item["xyz"]==tuple(end["typed_xyz"]),
                         "ambiguous topology under typed endpoint")
                    item["rd"].add(own["rd"])
                    item["keys"].add((p*4096+k,side))
        i=0
        heads=set()
        while i<n4:
            k=p*4096+i
            q=a4+10*i
            marker=raw[q]
            d=marker&15
            need(1<=d<=8 and k in vertices,"invalid ordinary S4 head")
            need(d<=4 or i+1<n4,"unsupported last wide S4")
            slots=q+(2 if d<=4 else 4)
            bits=(marker>>4) if d<=4 else raw[q+1]
            lifted = {(p*4096+struct.unpack_from("<H",raw,slots+2*j)[0],(bits>>j)&1) for j in range(d)}
            need(len(lifted)==d and lifted==vertices[k]["keys"],"missing or misoriented actual S4 arm")
            heads.add(k)
            i+=2 if d>4 else 1
        need(heads=={k for k in vertices if k>>12==p} and
             set(range(n5))=={k&4095 for k in edges if k>>12==p},"orphaned physical sidecar keys")

        for eid,tag,rd,word,d,u in struct.iter_unpack("<HBIBBH",raw[a8:a9]):
            mode=((word>>2)&3,word&3)
            key=p*4096+eid
            need(tag==0 and eid in named and named[eid]==rd and mode.count(3)==1,
                 "S8 names a foreign or unknown physical road")
            # Only attested split singleton rows; do not fill unknown ranges.
            side=int(mode[0]==3)
            m=mode[side]
            start = u + 65536*((word>>4)&3)
            start += int(m in (0,1) and start%2!=m)
            delta = d+256*(word>>6)
            need(m in (0,1) and delta==0 and 0<start<262144 and (key,side,start) not in spans,
                 "live S8 only supported in confirmed singleton dialect")
            spans[key,side,start]=rd
    s8={}
    for row in road["addresses"]:
        key=(row["s5_key"],row["side"],row["number"])
        need(key not in s8 and spans.get(key)==row["rd"] and row["position_class"]==4,
             "S8 proof disagrees with actual exact physical row")
        s8[key]=row
    need(set(s8)==set(spans),"unattested S8 singleton")
    return {"edges":edges,"heads":vertices,"street_names":names,"street_ids":ids,
            "s8":s8,"pages":pages}


def zip_read(raw):
    need(24<len(raw)<=LIMIT and raw[:4]==b"zip\1","invalid ZIP1 physical prefix or extent")
    step,size,peak=struct.unpack_from("<III",raw,4)
    need(step==3072 and HEADER<=size<=LIMIT,"invalid ZIP1 logical size/pitch")
    pages=(size+step-1)//step
    t=16+4*(pages+1)
    need(t<len(raw),"short ZIP1 directory")
    off=struct.unpack_from(f"<{pages+1}I",raw,16)
    need(off[0]==t and off[-1]==len(raw),"dangling ZIP1 page cursor")
    members=[]; out=[]
    for i,(a,b) in enumerate(zip(off,off[1:])):
        n=min(step,size-i*step)
        need(0<b-a<=n,"invalid ZIP1 span")
        m=raw[a:b]
        if len(m)==n:
            logical=m
        else:
            d=zlib.decompressobj()
            logical=d.decompress(m,n+1)
            need(len(logical)==n and d.eof and not d.unused_data and not d.unconsumed_tail,
                 "ZIP1 decompressed member size")
        out.append(logical)
        members.append((a,b,n))
    need(peak==max(b-a for a,b,_ in members),"wrong ZIP1 max span")
    return b"".join(out),tuple(members)


def unwrap(role, data, common):
    need(len(data)>=HEADER and data[:84]==common,"foreign disabled resource edition: "+role)
    if role=="PDX":
        need(data[84:94]==b"\x1a"+bytes(9),"PDX role header")
        return 0
    kind,n,size=struct.unpack_from("<HII",data,84)
    need(kind==KINDS[role] and n>0 and
         size==(len(data) if role in ("RD","TYP","CTY") else len(data)-HEADER),
         "invalid typed resource count/size: "+role)
    return n


def cstring(raw, pos, end, limit):
    q=raw.find(b"\0",pos,min(end,pos+limit))
    need(q>pos,"missing bounded text field")
    text=raw[pos:q].decode("ascii")
    need(re.fullmatch(r"[A-Z0-9 ]+",text),"unsupported authored ASCII")
    return text,q+1


def textslot(raw, *, optional=False):
    left,sep,right=raw.partition(b"\0")
    s=left.decode("ascii")
    need((optional or s) and not any(right) and re.fullmatch(r"[A-Z0-9 ]*",s),
         "noncanonical fixed text")
    return s


def fixed_tables(data,counts,graph):
    raw=data["CTY"]; n=counts["CTY"]
    need(n<=128 and len(raw)==HEADER+178*n,"CTY stride")
    cities=[]
    for i,k in enumerate(range(HEADER,len(raw),178)):
        r=raw[k:k+178]
        need(int.from_bytes(r[:4],"little")==i and not any(r[4:34]+r[110:]),
             "CTY self index or unproved fields")
        cities.append(textslot(r[34:110]))
    need(len(set(cities))==len(cities),"ambiguous CTY label")
    raw=data["TYP"]
    need(len(raw)==HEADER+54*counts["TYP"],"TYP stride")
    kinds=[]
    for k in range(HEADER,len(raw),54):
        need(not any(raw[k:k+13]),"unproved TYP fields")
        kinds.append(textslot(raw[k+13:k+54],optional=True))
    need(len(set(kinds))==len(kinds),"duplicate TYP slot")
    raw=data["RD"]
    n=counts["RD"]
    need(n==len(graph["street_names"]) and len(raw)==HEADER+60*n,"RD stride/domain")
    names={}; boxes={}; used=set()
    for i,k in enumerate(range(HEADER,len(raw),60)):
        row=raw[k:k+60]
        t=struct.unpack_from("<H",row,5)[0]
        x,y,w,h=struct.unpack_from("<4i",row,8)
        s=textslot(row[24:60])
        need(t<len(kinds) and not any(row[:5]+row[7:8]) and min(w,h)>=0,"RD bounds or TYP pointer")
        s += " "+kinds[t] if kinds[t] else ""
        need(s==graph["street_names"][i],"RD/TYP name changed against typed S7")
        names[i],boxes[i]=s,(x,y,x+w,y+h)
        used.add(t)
        touched={tuple(e["typed_xyz"][:2]) for r in graph["edges"].values() if r["rd"]==i for e in r["ends"]}
        need(touched and boxes[i]==(min(a for a,b in touched),min(b for a,b in touched),
                                    max(a for a,b in touched),max(b for a,b in touched)),
             "RD does not bound exact named graph")
    need(used==set(range(len(kinds))),"unowned TYP rows")
    return tuple(cities),names,boxes


def corners(data,counts,graph,names,boxes):
    io,il=data["IOF"],data["IL"]
    need(counts["IOF"]==len(names) and len(io)==HEADER+6*len(names),"wrong IOF owner domain")
    cur=HEADER
    out={}
    for owner in names:
        start,count=struct.unpack_from("<IH",io,HEADER+6*owner)
        need(start==cur and 2<=count<96,"implicit, sparse or unowned IOF pointer")
        seq=[]
        for _ in range(count):
            need(cur+12<=len(il),"short IL row")
            target,key=struct.unpack_from("<II",il,cur)
            host=graph["heads"].get(key)
            lab,nxt=cstring(il,cur+11,len(il),46)
            need(host and {owner,target}<=host["rd"] and target!=owner and
                 all(r[0]!=target for r in seq) and lab==names[target] and not any(il[cur+8:cur+11]),
                 "IL label or typed S4 ownership mismatch")
            x,y,_=host["xyz"]; xa,ya,xb,yb=boxes[owner]
            need(xa<=x<=xb and ya<=y<=yb,"IL lies beyond RD extent")
            seq.append((target,key,lab.encode("ascii")))
            cur=nxt
        out[owner]=tuple(seq)
    need(cur==len(il) and counts["IL"]==sum(map(len,out.values())),"orphan IL records or count")
    return out


def pdx_body(data, packed_members, cities, graph, names):
    need(len(data)>158,"short PDX body")
    x0,y0,x1,y1,w,h,n,c,ni,di,nr,ap,mi,ei,mr,bp=struct.unpack_from(">6i10I",data,94)
    need(w==x1-x0>0 and h==y1-y0>0 and 0<n<=16 and 158==c<di<ap<ei<bp<len(data)
         and di+12*ni==ap and ei+12*mi==bp and 0<ni<=nr<=1024 and 0<mi<=mr<=1024,
         "PDX global tables/bounds")
    tables=[tuple(struct.iter_unpack(">III",data[lo:hi])) for lo,hi in ((di,ap),(ei,bp))]
    bases=(ap,bp); ends=(ei,len(data))
    for t,base,end in zip(tables,bases,ends,strict=True):
        ps=[q[2] for q in t]
        need(ps[0]==0 and ps==sorted(set(ps)) and ps[-1]<end-base,"PDX unowned payload offsets")

    def item(pos,end):
        s=pos
        title,pos=cstring(data,pos,end,96)
        label,pos=cstring(data,pos,end,96)
        need(pos+8<=end,"short PDX numeric prefix")
        n,city=struct.unpack_from(">II",data,pos); pos+=8
        cname,pos=cstring(data,pos,end,96)
        note,pos=cstring(data,pos,end,96)
        need(pos+20<=end and city<len(cities) and cities[city]==cname,"PDX CTY mismatch")
        x,y,key,o1,o2=struct.unpack_from(">iiIII",data,pos); pos+=20
        edge=graph["edges"].get(key)
        need(edge and names[edge["rd"]]==label and 1<=o1<=7 and 1<=o2<=3 and x0<=x<x1 and y0<=y<y1,
             "PDX named S7 or selector not bound")
        (ax,ay),(bx,by)=(e["typed_xyz"][:2] for e in edge["ends"])
        need((bx-ax)*(y-ay)==(by-ay)*(x-ax) and min(ax,bx)<=x<=max(ax,bx) and min(ay,by)<=y<=max(ay,by),
             "PDX point not on explicit physical S5")
        return (title,label,n,city,cname,note,x,y,key,o1,o2,data[s:pos]),pos

    used=[0,0]; tallies=[0,0]; cats={}
    for _ in range(n):
        title,c=cstring(data,c,di,64)
        need(c+41<=di,"short PDX catalogue metadata")
        code,amount,k1,o1,dx,dy,nx,ny,k2,o2,mode=struct.unpack_from(">10IB",data,c); c+=41
        need(code not in cats and [o1,o2]==[x*12 for x in used] and 1<=k1<=ni-used[0] and
             0<=k2<=mi-used[1] and mode in (1,2) and min(dx,dy)>0 and
             (nx,ny)==((w+dx-1)//dx,(h+dy-1)//dy),"PDX catalogue index scope")
        projected=[]
        for i,k in enumerate((k1,k2)):
            t=tables[i]; seq=[]; prev=-1; last=-1
            for j in range(used[i],used[i]+k):
                q,count,p=t[j]
                need(q>prev and 0<count<=1024,"PDX bucket directory")
                cur=bases[i]+p
                limit=bases[i]+t[j+1][2] if j+1<len(t) else ends[i]
                arr=[]
                for z in range(count):
                    r,cur=item(cur,limit)
                    city=r[3]
                    if i==0:
                        need((city==q and city>last if z==0 else city>=last) and (mode!=1 or city==q),
                             "PDX primary city grouping")
                        last=city
                    else:
                        cell=(r[6]-x0)//dx*ny+(r[7]-y0)//dy
                        need(cell==q,"secondary cell does not own exact row")
                    arr.append(r)
                if i==0 and mode==2:
                    need(sum(r[3]!=arr[-1][3] for r in arr)<67 and (j==used[i]+k-1 or count>=67),
                         "PDX mode-2 city threshold")
                need(cur==limit,"PDX bucket does not own its full physical span")
                seq.append(((q,count,p),tuple(arr)))
                prev=q; tallies[i]+=count
            used[i]+=k
            projected.append(tuple(seq))
        cats[code]=(title,mode,amount,(dx,dy,nx,ny),*projected)
    need(c==di and used==[ni,mi] and tallies==[nr,mr],"PDX catalogue exhaustiveness")
    return {"logical":data,"pages":packed_members,"categories":cats,"cities":cities,
            "bounds":(x0,y0,x1,y1),"directory_start":(di,ei),"payload_start":(ap,bp),"rows":(nr,mr)}


def decode(road, members):
    need(set(members)==set(FILES),"missing or foreign resource")
    graph=named_graph(road); common=common_prefix(road); logical={}; indexes={}
    for r,raw in members.items():
        if FILES[r].endswith(".zip1"):
            logical[r],indexes[r]=zip_read(raw)
        else:
            logical[r],indexes[r]=raw,()
    counts={r:unwrap(r,data,common) for r,data in logical.items()}
    cities,names,boxes=fixed_tables(logical,counts,graph)
    x=corners(logical,counts,graph,names,boxes)
    y=pdx_body(logical["PDX"],indexes["PDX"],cities,graph,names)
    return {**graph,"edition_sha256":road["edition_sha256"],"revision_sha256":road["revision_sha256"],
            "common_prefix":common,"logical":logical,"members":indexes,"counts":counts,"cities":cities,
            "corners":x,"pdx":y}


def verify_intent(decoded, intent):
    """Validate decoded semantic membership against the exact external plan."""
    names=decoded["street_names"]
    by_head={x["node"]:k for k,x in decoded["heads"].items()}
    by_edge={(x["part"],x["edge"]):(k,x) for k,x in decoded["edges"].items()}
    need(decoded["cities"]==tuple(intent["cities"]) and
         decoded["pdx"]["bounds"]==tuple(intent["bounds"]),"civic source changed")
    corners={o:[] for o in names}
    for o,t,h in intent["corners"]:
        corners[o].append((t,by_head[h],names[t].encode("ascii")))
    need({k:tuple(v) for k,v in corners.items()}==decoded["corners"],
         "directed corner output differs from explicit municipal mock evidence")
    source={}
    for ident,title,city,part,logical,a,b,(x,y),n,side in intent["sites"]:
        key,owner=by_edge[part,logical]
        need([e["node"] for e in owner["ends"]]==[a,b],"directed POI source end changed")
        if n is not None:
            at=decoded["s8"].get((key,side,n))
            need(at is not None and at["xy"]==[x,y],"POI no longer owns typed S8 approach")
        source[ident]=(title,n,city,names[owner["rd"]],x,y,key)
    dd=decoded["pdx"]["categories"]
    need(tuple(dd)==tuple(c["code"] for c in intent["categories"]),"explicit source catalogue set changed")
    for c,(title,mode,n,(dx,dy,nx,ny),pri,sec) in zip(intent["categories"],dd.values(),strict=True):
        need((title,mode,n,(dx,dy))==(c["name"],c["mode"],c["declared"],tuple(c["pitch"])),
             "explicit source catalogue metadata changed")
        starts=decoded["pdx"]["bounds"][:2]
        for i,(kind,deck) in enumerate((("primary",pri),("secondary",sec))):
            expect=[]
            for ident,v,s2,s3 in c[kind]:
                title,civic,city,label,x,y,key=source[ident]
                need(civic is None or civic==v,"number changed from typed approach")
                note="FICTIONAL HOUSE TEST" if civic is not None else "FICTIONAL LANDMARK"
                cell=(x-starts[0])//dx*ny+(y-starts[1])//dy
                expect.append((cell,(title,label,v,city,decoded["cities"][city],note,x,y,key,s2,s3)))
            if i:
                expect.sort(key=lambda x:x[0])
            need(tuple(x[1] for x in expect)==tuple(z[:-1] for _,seq in deck for z in seq),
                 "physical PDX record disagrees with explicit source selection or order")
    return True


def read_pack(road_layout, package_dir, *, expected_edition=None, road=None):
    road=open_road(road_layout) if road is None else road
    package_dir=Path(package_dir)
    need(package_dir.is_dir() and not package_dir.is_symlink() and package_dir.name.endswith(".NON_DRIVABLE"),
         "expected held package directory")
    names=set(FILES.values())|{RECEIPT,INTENT}
    need({q.name for q in package_dir.iterdir()}==names,"wrong package member set")
    r=parse(bounded(package_dir/RECEIPT)); i=bounded(package_dir/INTENT)
    expected=road["edition_sha256"] if expected_edition is None else expected_edition
    need(r["schema"]==SCHEMA and r["status"]=="BLOCKER 001 / NO_GO" and r["accepted_gates"]==[] and
         r["source_is_fictional"] is True and r["iso_created"] is False and r["installed"] is False and
         r["edition_sha256"]==road["edition_sha256"]==expected and
         r["revision_sha256"]==road["revision_sha256"] and r["intent_sha256"]==sha(i),
         "wrong resource edition/road revision or scope")
    # The authoritative lane receipt carries full hashes, not the truncated
    # diagnostic prefix. Every actual member is checked before decoding.
    raw={k:bounded(package_dir/v) for k,v in FILES.items()}
    rec={FILES[k]:{"bytes":len(v),"sha256":sha(v)} for k,v in raw.items()}
    need(rec==r["files"],"materialized package byte/hash mismatch")
    d=decode(road,raw)
    need(r["common_disabled_sha256"]==sha(d["common_prefix"]) and
         r["graph_pages_sha256"]=={str(k):sha(b) for k,b in d["pages"].items()} and
         r["logical_sha256"]=={k:sha(v) for k,v in d["logical"].items()} and
         tuple(r["pdx_primary_secondary_rows"])==d["pdx"]["rows"] and
         r["role_counts"]==d["counts"] and set(r["output_roles"])==set(FILES),
         "receipt does not describe independently consumed bytes")
    intent=parse(i)
    need(intent["source_road_fixture_sha256"]==road["source_sha256"],"pack intent belongs to another road source")
    verify_intent(d,intent)
    return {**d,"intent":intent,"receipt":r}
