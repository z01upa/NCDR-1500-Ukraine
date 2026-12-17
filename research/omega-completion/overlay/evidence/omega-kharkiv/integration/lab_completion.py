"""Only the detached, pinned city diagnostic profile. Never a native resource."""
from collections import Counter
from struct import Struct, unpack_from
from lab_metric import require
from lab_transport_obligations import digest

MP='06662bc79627bccfbe8d4d844ea69f7d461d014b2dbff00d443fa1b415c97cc1'
OSM='b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52'
FEA='937446e6330ead780a5dd75f447b54f865eb2597cfe861ff25ccbc4fa3463599'

def read_grid(buf):
    require(digest(buf)==FEA and buf.startswith(b'LAB-FEA-ONLY!') and
            unpack_from('>I',buf,88)==(4,), 'wrong diagnostic graphics profile')
    row=Struct('>BBHiiiBBiihh')
    cursor=404
    for z in range(4):
        x,y,X,Y,dx,dy,nx,ny=unpack_from('>8i',buf,100+76*z)
        require((nx,ny)==((X-x)//dx+1,(Y-y)//dy+1) and
                unpack_from('>I',buf,172+76*z)==(cursor,), 'directory layout')
        directory=cursor
        cursor+=10*(nx*ny+1)
        points=Counter()
        for i in range(nx*ny):
            off,n,k=unpack_from('>IIH',buf,directory+i*10)
            require(off==cursor and n==row.size*k,'bad cell extent')
            for kind,flags,sub,m,a,b,mask,label,u,v,h,j in row.iter_unpack(buf[off:off+n]):
                require((kind,flags,sub,m,mask,label)==(125,3,9,2,5,0) and
                        (a,b)==(u,v) and ((a-x)//dx,(b-y)//dy)==(i%nx,i//nx)
                        and x<=u+h<=X and y<=v+j<=Y and (h or j),'bad anchor or segment')
                points[u,v,u+h,v+j]+=1
            cursor+=n
        require(unpack_from('>IIH',buf,directory+nx*ny*10)==(cursor,0,0),'bad sentinel')
        if z==0: reference=points
        require(points.total()==109444 and points==reference,'detached level coverage mismatch')
    require(cursor==len(buf),'unconsumed geometry')
