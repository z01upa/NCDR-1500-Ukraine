"""Independent FEA record codec, not a complete resource writer. No OEM inputs embedded."""
from dataclasses import dataclass
import struct,zlib
HEADER=struct.Struct('>BBHiiiB')
ABS=struct.Struct('>ii')
DELTA=struct.Struct('>hh')
@dataclass(frozen=True)
class Feature:
    kind:int
    flags:int
    subtype:int
    anchor:tuple
    mask:int
    label:bytes
    points:tuple

def decode(buf,offset=0):
    if not 0<=offset<=len(buf)-HEADER.size: raise ValueError('header outside cell')
    kind,flags,sub,n,x,y,mask=HEADER.unpack_from(buf,offset)
    if n<2: raise ValueError('unsupported point count')
    pos=offset+HEADER.size
    cut=buf.find(b'\0',pos,pos+35)
    label=buf[pos:cut if cut>=0 else pos+35]
    pos+=len(label)+int(cut>=0)
    end=pos+(8*n if kind==195 else 4+4*n)
    if end>len(buf): raise ValueError('geometry outside cell')
    if kind==195:
        points=tuple(ABS.iter_unpack(buf[pos:end]))
    else:
        points=[ABS.unpack_from(buf,pos)]
        for dx,dy in DELTA.iter_unpack(buf[pos+8:end]):
            a,b=points[-1]
            if not all(-2**31<=v<2**31 for v in (a+dx,b+dy)): raise ValueError('coordinate overflow')
            points.append((a+dx,b+dy))
        points=tuple(points)
    return Feature(kind,flags,sub,(x,y),mask,label,points),end

def encode(row):
    if len(row.points)<2 or len(row.label)>35 or b'\0' in row.label: raise ValueError('point count or label unsupported')
    dst=bytearray(HEADER.pack(row.kind,row.flags,row.subtype,len(row.points),*row.anchor,row.mask))
    dst.extend(row.label)
    if len(row.label)<35: dst.append(0)
    dst.extend(ABS.pack(*row.points[0]))
    for (a,b),(x,y) in zip(row.points,row.points[1:]):
        if not all(-2**31<=v<2**31 for v in (x,y)):raise ValueError('coordinate overflow')
        dst.extend(ABS.pack(x,y) if row.kind==195 else DELTA.pack(x-a,y-b))
    return bytes(dst)

def cell(data,level,index):
    if not 0<=level<4:raise ValueError('unsupported level')
    nx,ny=struct.unpack_from('>II',data,124+76*level)
    if not 0<=index<nx*ny:raise ValueError('index outside grid')
    d=struct.unpack_from('>I',data,172+76*level)[0]
    a,n,c,b=struct.unpack_from('>IIHI',data,d+index*10)
    if not d+10*(nx*ny+1)<=a<=b<=len(data) or n>64000000:raise ValueError('invalid extent')
    if b-a==n: buf=data[a:b]
    else:
        z=zlib.decompressobj()
        buf=z.decompress(data[a:b],n+1)
        if not z.eof or z.unused_data or len(buf)!=n:raise ValueError('compression/extent')
    return buf,c,a,b

def records(buf,count):
    pos=0
    for _ in range(count):
        row,end=decode(buf,pos)
        yield pos,end,row
        pos=end
    if pos!=len(buf):raise ValueError('unconsumed cell bytes')

def native_points(row):
    """Model stock decoded point buffer separately from lossless source points."""
    pts=row.points
    if row.kind==195:return pts
    out=[pts[0]]
    for i in range(1,len(pts)-1):
        duplicate=pts[i]==pts[i-1]
        bracketed=i>=2 and pts[i-2]==pts[i-1] and pts[i+1]==pts[i]
        out.append((-18000000,-18000000) if duplicate or bracketed else pts[i])
    return tuple(out+[pts[-1]])
