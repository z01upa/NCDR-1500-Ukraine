"""Synthetic-only FEA stress fixture, not usable on an original head unit."""
from hashlib import sha256
from struct import pack_into,unpack_from
from cell_storage import Cell
from fea_records import Feature,encode
from level_frame import emit_level
from pathlib import Path
import sys

def source(l,i,grid):
    x,y,dx,dy,nx,ny=grid
    u=x+i%nx*dx;v=y+i//nx*dy
    if i in (1,4):return ()
    if i==5:
        # High-entropy legal-length label and varied record words exercise raw storage.
        coords=((u+1,v+2),(u+dx,v+dy))
        return (Feature(26,0xa1,0xa9fe,(u+3,v+3),0xa5,
          sha256(b'orientation-fixture'+bytes([l])).digest().hex()[:35].encode(),coords),)
    c=((u+8,v+10),(u+2,v+3),(u+(dx+2 if l<2 else dx),v+8))
    line=Feature(20+l,0,0,c[0],0,b'LINE',c)
    if i==3:
        return (line,)*9
    if i==2 and l:
        p=(u,v)
        return (line,Feature(195,7,0,(0,0),0,b'POINT',(p,p)))
    return (line,)

def build():
    d=bytearray(404)
    max_plain=max_stored=0
    for l in range(4):
        dx,dy=97+l*31,71+l*11
        x,y,nx,ny=-700,-900,3,2
        g=(x,y,dx,dy,nx,ny)
        pack_into('>19i',d,100+76*l,x,y,x+nx*dx-1,y+ny*dy-1,dx,dy,nx,ny,0,1,l+1,0,0,0,0,0,0,0,len(d))
        cells=[]
        for i in range(nx*ny):
            rows=source(l,i,g)
            cells.append(Cell(b''.join(encode(f) for f in rows),len(rows)))
        frame=emit_level(cells,len(d),l,g)
        offsets=[unpack_from('>I',frame,j*10)[0] for j in range(len(cells)+1)]
        max_plain=max(max_plain,*(len(c.plain) for c in cells))
        max_stored=max(max_stored,*(b-a for a,b in zip(offsets,offsets[1:])))
        d+=frame
    pack_into('>III',d,88,4,max_plain,max_stored)
    return bytes(d)

if __name__=='__main__':
    if len(sys.argv)!=2:raise SystemExit('usage: extended.py OUTPUT')
    data=build()
    with Path(sys.argv[1]).open('xb') as f:f.write(data)
    print(f'SYNTHETIC_NO_GO {len(data)} bytes {sha256(data).hexdigest()}')
