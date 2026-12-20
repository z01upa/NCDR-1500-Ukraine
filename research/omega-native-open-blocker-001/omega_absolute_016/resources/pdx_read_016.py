"""Independent exact reader for OMEGA 016's deliberately disabled PDX family.

This module imports neither the compiler nor the legacy PDX writers.
"""
import struct
import zlib


def need(ok, message):
    if not ok:
        raise ValueError(message)


LIMIT = 1 << 20
HEADER = 94
STEP = 3072
MARK = b"NON-DRIVABLE\x00"


def unpack_zip(raw):
    need(type(raw) is bytes and 28 < len(raw) <= LIMIT, "ZIP1 physical size")
    need(raw[:4] == b"zip\x01", "no ZIP1 marker")
    page, n, maximum = struct.unpack_from("<III", raw, 4)
    need(page == STEP and HEADER <= n <= LIMIT, "ZIP1 logical size or pitch")
    pages = (n+page-1)//page
    table_base = 16+4*(pages+1)
    need(table_base < len(raw), "incomplete ZIP1 cursor table")
    offsets = struct.unpack_from(f"<{pages+1}I", raw, 16)
    need(offsets[0] == table_base and offsets[-1] == len(raw), "ZIP1 page framing")
    out, members = [], []
    for i,(a,b) in enumerate(zip(offsets,offsets[1:])):
        expected = min(page,n-page*i)
        need(0 < b-a <= expected, "ZIP1 page cursor order or size")
        piece = raw[a:b]
        if len(piece) == expected:
            out.append(piece)
        else:
            dc = zlib.decompressobj()
            expanded = dc.decompress(piece,expected+1)
            need(len(expanded)==expected and dc.eof and not dc.unused_data and not dc.unconsumed_tail,
                 "ZIP1 compressed member extent")
            out.append(expanded)
        members.append((a,b,expected))
    need(max(b-a for a,b,_ in members) == maximum, "ZIP1 max span")
    return b"".join(out),tuple(members)


def cities(raw, common):
    need(len(common)==84 and common.startswith(MARK) and len(raw)>=HEADER and raw[:84]==common,
         "nonmatching disabled CTY identity")
    kind,count,size=struct.unpack_from("<HII",raw,84)
    need(kind==3 and 0<count<=128 and size==len(raw)==HEADER+178*count,"CTY count or size")
    names = []
    for i in range(count):
        p=HEADER+i*178
        r=raw[p:p+178]
        q=int.from_bytes(r[:4],"little")
        label=r[34:110].split(b"\0",1)[0]
        need(q==i and 0<len(label)<76,"CTY self index or label")
        names.append(label.decode("ascii"))
    need(len(set(names))==len(names),"duplicate CTY label")
    return tuple(names)


def graph_edges(pages):
    """Verify absolute S0, signed typed local S4/S5 and named S7 on actual bytes."""
    need(0<len(pages)<=16,"bounded graph")
    found = {}
    for parcel,raw in pages.items():
        need(type(parcel) is int and 0<=parcel<65535 and len(raw)>=46,
             "parcel typed ID or size")
        off0,n0,end0=struct.unpack_from("<HHH",raw,0)
        off4,n4,off5,n5,end5=struct.unpack_from("<HHHHH",raw,16)
        off7,n7,end7=struct.unpack_from("<HHH",raw,28)
        need(46==off0<end0<=off4<off5<end5<=off7<end7<=len(raw) and
             end0-off0==10*n0 and off5-off4==10*n4 and end5-off5==14*n5 and
             end7-off7==7*n7 and n4==n0 and n5==n7 and n5<4096,"parcel section extents")
        xy = tuple((x,y) for kind,x,y in struct.iter_unpack("<Hii",raw[off0:end0]) if kind==0)
        need(len(set(xy))==len(xy)==n0,"absolute S0 points required")
        rd_by_edge={}
        for k,tag,rd in struct.iter_unpack("<HBI",raw[off7:end7]):
            need(not tag and 0<=k<n5 and k not in rd_by_edge,"ordinary unique S7 names")
            rd_by_edge[k]=rd
        for k, (flags, a, b, length) in enumerate(struct.iter_unpack("<H4xHHI",raw[off5:end5])):
            need(not flags&0xB000 and length>=4 and 0<=a<n4 and 0<=b<n4 and a!=b,
                 "unsupported local S5")
            for side,h in enumerate((a,b)):
                tag,_,*arms=struct.unpack_from("<BB4H",raw,off4+10*h)
                degree=tag&15
                need(1<=degree<=4 and arms[:degree].count(k)==1 and ((tag>>(4+arms[:degree].index(k)))&1)==side,
                     "S4 typed ownership disagrees with ordered S5 ends")
            found[parcel*4096+k]=(rd_by_edge[k],xy[a],xy[b],length)
    return found


def row(data, pos, stop, names, edges, bounds):
    begin=pos
    def text():
        nonlocal pos
        end=data.find(b"\0",pos,min(stop,pos+96))
        need(end>pos,"missing or overlength PDX string")
        s=data[pos:end].decode("ascii")
        pos=end+1
        return s
    name,address=text(),text()
    need(pos+8<=stop,"PDX numeric prefix bounds")
    v,city=struct.unpack_from(">II",data,pos)
    pos+=8
    city_label,detail=text(),text()
    need(pos+20<=stop and city<len(names) and city_label==names[city],
         "PDX CTY label and numeric ordinal disagree")
    x,y,key,sel2,sel3=struct.unpack_from(">iiIII",data,pos)
    need(bounds[0]<=x<bounds[2] and bounds[1]<=y<bounds[3] and key in edges and
         1<=sel2<=7 and 1<=sel3<=3,"PDX bounded point/typed edge/selectors")
    _,(ax,ay),(bx,by),_=edges[key]
    need((bx-ax)*(y-ay)==(by-ay)*(x-ax) and min(ax,bx)<=x<=max(ax,bx) and
         min(ay,by)<=y<=max(ay,by),"declared fictional road position not on exact S5")
    pos+=20
    return (name,address,v,city,city_label,detail,x,y,key,sel2,sel3,data[begin:pos]),pos


def read(physical,cty,common,pages):
    require_common = len(common)==84 and common.startswith(MARK)
    need(require_common,"reader accepts disabled role only")
    data,packed=unpack_zip(physical)
    names=cities(cty,common)
    edges=graph_edges(pages)
    need(len(data)>158 and data[:84]==common and data[84:94]==b"\x1a"+bytes(9),
         "disabled PDX prefix or role")
    x1,y1,x2,y2,w,h,nc,cp,nb1,i1,nr1,d1,nb2,i2,nr2,d2=struct.unpack_from(">6i10I",data,94)
    need(w==x2-x1>0 and h==y2-y1>0 and 0<nc<=16 and 158==cp<i1<d1<i2<d2<len(data) and
         i1+nb1*12==d1 and i2+nb2*12==d2 and 0<nb1<=nr1<=1024 and 0<nb2<=nr2<=1024,
         "PDX region/counts/global directory spans")
    bounds=(x1,y1,x2,y2)
    dirs=tuple(tuple(struct.iter_unpack(">III",data[i:j])) for i,j in ((i1,d1),(i2,d2)))
    spans=((d1,i2),(d2,len(data)))
    for seq,(start,stop) in zip(dirs,spans,strict=True):
        advances=[e[2] for e in seq]
        need(advances[0]==0 and advances==sorted(set(advances)) and
             advances[-1]<stop-start,"global payload cursor order")
    categories={}
    done1=done2=tot1=tot2=0
    for _ in range(nc):
        mark=data.find(b"\0",cp,min(cp+64,i1))
        need(mark>cp and mark+42<=i1,"catalogue label/extent")
        label=data[cp:mark].decode("ascii")
        code,declare,c1,o1,dx,dy,nx,ny,c2,o2,mode=struct.unpack_from(">10IB",data,mark+1)
        cp=mark+42
        need(code not in categories and o1==done1*12 and o2==done2*12 and
             0<c1<=nb1-done1 and 0<=c2<=nb2-done2 and mode in (1,2) and dx>0 and dy>0 and
             (nx,ny)==((w+dx-1)//dx,(h+dy-1)//dy),"catalogue local directory or grid contract")
        blocks=[]
        for stage,(d,i,j,(chunk,limit)) in enumerate(zip(
                dirs,(done1,done2),(c1,c2),spans,strict=True)):
            prev=-1
            last_city=-1
            deck=[]
            for q in range(i,i+j):
                key,count,offset=d[q]
                need(prev<key and 0<count<=1024,"invalid local key order or extent")
                prev=key
                ptr=chunk+offset
                upper=chunk+d[q+1][2] if q+1<len(d) else limit
                rows=[]
                for _ in range(count):
                    item,ptr=row(data,ptr,upper,names,edges,bounds)
                    if stage:
                        cell=(item[6]-x1)//dx*ny+(item[7]-y1)//dy
                        need(cell==key,"secondary row in the wrong grid cell")
                    else:
                        city=item[3]
                        need((city>last_city and city==key) if not rows else city>=last_city,
                             "primary bucket city ordering")
                        need(mode!=1 or city==key,"mode 1 primary bucket spans multiple cities")
                        last_city=city
                    rows.append(item)
                need(ptr==upper,"global index count does not consume exact bucket")
                deck.append(((key,count,offset),tuple(rows)))
            if not stage and mode==2:
                for qi,(t,rows) in enumerate(deck):
                    last=rows[-1][3]
                    before=sum(x[3]!=last for x in rows)
                    need(before<67 and (qi==len(deck)-1 or t[1]>=67),
                         "mode 2 bucket splits too soon or after the first threshold crossing")
            blocks.append(tuple(deck))
        done1+=c1
        done2+=c2
        tot1+=sum(t[1] for t,_ in blocks[0])
        tot2+=sum(t[1] for t,_ in blocks[1])
        categories[code]=(label,mode,declare,(dx,dy,nx,ny),*blocks)
    need((cp,done1,done2,tot1,tot2)==(i1,nb1,nb2,nr1,nr2),"catalogue exhaustiveness")
    return {"logical":data,"pages":packed,"categories":categories,"cities":names,"edges":edges,"bounds":bounds,
            "directory_start":(i1,i2),"payload_start":(d1,d2),"rows":(nr1,nr2)}
