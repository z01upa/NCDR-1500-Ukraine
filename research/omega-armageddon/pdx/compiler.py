"""Explicit lab 8231 profile, no automatic alias or bucket selection."""
from collections import namedtuple
from struct import pack,pack_into
from pdx_buckets import build
from pdx_spatial_writer import spatial
import zlib
Point=namedtuple('Point','name address number_candidate city_key city phone x y tail_a tail_b tail_c')

def compile_lab(bounds,step,rows,partition,selection):
    xmin,ymin,xmax,ymax=bounds
    dx,dy=step
    if not all(type(n) is int and 0<n<2**31 for n in step):raise ValueError('step')
    if not all(type(n) is int and -2**31<=n<2**31 for n in bounds):raise ValueError('bounds')
    w,h=xmax-xmin,ymax-ymin
    nx,ny=(w+dx-1)//dx,(h+dy-1)//dy
    if not 0<w<2**31 or not 0<h<2**31 or nx*ny>2**32:raise ValueError('extent')
    if not rows or not selection or not len(rows)<=100000:raise ValueError('empty or oversized input')
    for p in rows:
        if not p.name or not all(type(s) is bytes and len(s)<=n and all(32<=b<=126 for b in s)
                for s,n in zip((p.name,p.address,p.city,p.phone),(35,57,35,19))):raise ValueError('reviewed ASCII required')
        if not all(type(n) is int and 0<=n<2**32 for n in (p.number_candidate,p.city_key,*p[-3:])):raise ValueError('field')
        if not (type(p.x) is int and type(p.y) is int and xmin<=p.x<xmax and ymin<=p.y<ymax):raise ValueError('outside half-open lab grid')
    a,b,_=build([(2,rows,partition)])
    c,d,_=spatial(bounds,[(dx,dy,ny,rows,selection)])
    cat=b'LAB LIBRARY\0'+pack('>10IB',8231,len(rows),len(a)//12,0,dx,dy,nx,ny,len(c)//12,0,2)
    start=158+len(cat)
    head=bytearray(94);head[:7]=b'SIEMENS';head[48:55]=b'LAB.PDX';pack_into('<H',head,84,26)
    head+=pack('>6i10I',*bounds,w,h,1,158,len(a)//12,start,len(rows),start+len(a),
               len(c)//12,start+len(a)+len(b),len(selection),start+len(a)+len(b)+len(c))
    data=bytes(head)+cat+a+b+c+d
    pages=[]
    for i in range(0,len(data),3072):
        raw=data[i:i+3072]
        p=zlib.compress(raw,9)
        pages.append(zlib.compress(raw,0) if len(raw)==len(p) else p)
    offsets=[20+4*len(pages)]
    for p in pages:offsets.append(offsets[-1]+len(p))
    return pack('<4sIII',b'zip\1',3072,len(data),max(map(len,pages)))+pack('<%dI'%len(offsets),*offsets)+b''.join(pages)
