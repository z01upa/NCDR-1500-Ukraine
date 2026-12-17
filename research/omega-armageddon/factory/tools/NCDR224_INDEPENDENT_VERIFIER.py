"""Independent bincode reader: never imports a writer or an in-memory writer model."""
from collections import Counter

def uint(b,i,n,signed=False):
    if i<0 or i+n>len(b):raise ValueError("short field")
    return int.from_bytes(b[i:i+n],"little",signed=signed)

def s0(data,n,signed_x=False):
    at=0; result=[]; runs=[]
    while at<len(data):
        count=uint(data,at,2)+1
        if len(result)+count>n or at+10+4*(count-1)>len(data):raise ValueError("S0 run extent")
        x,y=uint(data,at+2,4,True),uint(data,at+6,4,True)
        at+=10; coords=[(x,y)]
        for _ in range(count-1):
            x+=uint(data,at,2,signed_x);y+=uint(data,at+2,2,True)
            coords.append((x,y));at+=4
        result.extend(coords);runs.append(coords)
    if len(result)!=n:raise ValueError("S0 count")
    if not signed_x and any(a[0]>b[0] for a,b in zip(result,result[1:])):raise ValueError("S0 X order")
    return result,runs

def read(raw):
    if len(raw)<46 or len(raw)>65535:raise ValueError("payload size")
    index=[(uint(raw,i*4,2),uint(raw,i*4+2,2)) for i in range(11)]
    o,c=zip(*index)
    if o[0]!=46 or sorted(o)!=list(o) or o[-1]+uint(raw,44,2)!=len(raw):
        raise ValueError("section offsets or tail")
    sections=[raw[a:b] for a,b in zip(o,(*o[1:],len(raw)))]
    primary,runs=s0(sections[0],c[0])
    secondary,_=s0(sections[2],c[2],True)
    if c[0]!=c[4] or len(sections[4])!=10*c[4] or len(sections[5])!=14*c[5]:
        raise ValueError("S4/S5 stride/count")
    if len(sections[1])!=3*c[1] or len(sections[3])!=3*c[3]:
        raise ValueError("S1/S3 stride/count")
    for section,n in ((sections[1],c[0]),(sections[3],c[2])):
        if any(uint(section,i,2)>=n for i in range(0,len(section),3)):raise ValueError("tag endpoint")
    i=0;nodes={}
    while i<c[4]:
        b=sections[4]; start=10*i
        degree=b[start]&15
        if not 1<=degree<=7:raise ValueError("S4 degree")
        width=20 if degree>=5 else 10
        if start+width>len(b):raise ValueError("S4 continuation")
        q=start+(4 if width==20 else 2)
        refs=[uint(b,j,2) for j in range(q,q+degree*2,2)]
        if any(e>=c[5] for e in refs):raise ValueError("S4 edge index")
        nodes[i]=dict(refs=refs,prefix=b[start:q],suffix=b[q+degree*2:start+width])
        i+=width//10
    actual={i:Counter() for i in nodes}; edges=[]
    b=sections[5]
    for i in range(c[5]):
        q=i*14;flags=uint(b,q,2)
        ends=[]
        for at,mask in ((6,0x1000),(8,0x2000)):
            j=uint(b,q+at,2); foreign=bool(flags&mask)
            if (foreign and j>=c[2]) or (not foreign and j not in nodes):
                raise ValueError("S5 endpoint domain/head")
            if not foreign:actual[j][i]+=1
            ends.append((foreign,j))
        edges.append(dict(flags=flags,opaque=b[q+2:q+6],ends=ends,length_word=uint(b,q+10,4)))
    if any(Counter(v["refs"])!=actual[i] for i,v in nodes.items()):raise ValueError("S4/S5 incidence mismatch")
    return dict(index=index,sections=sections,coordinates=primary,secondary=secondary,runs=runs,nodes=nodes,edges=edges)
