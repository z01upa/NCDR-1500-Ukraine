"""Candidate viewport sidecar for a detached FEA. Does not patch Siemens indexing."""
from pathlib import Path
from fractions import Fraction
from collections import defaultdict
from hashlib import sha256
import json,struct,sys
sys.path.insert(0,str(Path(sys.argv[1])/'evidence/omega-phoenix/factory'))
from fea_records import cell,records
def hit(a,b,box):
    # Closed box, exact parameter intervals. Touch counts as visibility.
    low,high=0,1
    for i in (0,1):
        v=b[i]-a[i]; q=box[i]-a[i]; r=box[i+2]-a[i]
        if v==0:
            if q>0 or r<0:return False
        else:
            p,t=sorted((Fraction(q,v),Fraction(r,v)))
            low,high=max(low,p),min(high,t)
            if low>high:return False
    return True
def fast(a,b,box):
    # Separating axes test (rectangle axes plus segment normal).
    x,y=a; X,Y=b; l,d,r,t=box
    if max(x,X)<l or min(x,X)>r or max(y,Y)<d or min(y,Y)>t:return False
    vx,vy=X-x,Y-y
    pts=[vx*(k-y)-vy*(j-x) for j,k in ((l,d),(l,t),(r,d),(r,t))]
    return min(pts)<=0<=max(pts)
def require(c):
    if not c:raise ValueError('invalid detached FEA/index')
def build(data,level):
    x,y,X,Y,dx,dy,nx,ny=struct.unpack_from('>8i',data,100+76*level)
    refs=defaultdict(list)
    rows=[]
    def bounds(i,j):
        return x+i*dx,y+j*dy,x+(i+1)*dx,y+(j+1)*dy
    def span(box):
        l,b,r,t=box
        a=max(0,(l-x-1)//dx); e=min(nx-1,(r-x)//dx)
        c=max(0,(b-y-1)//dy); f=min(ny-1,(t-y)//dy)
        for j in range(c,f+1):
            for i in range(a,e+1):
                yield i,j
    for i in range(nx*ny):
        raw,n,*_=cell(data,level,i)
        for ordinal,(_,_,r) in enumerate(records(raw,n)):
            a,b=r.points
            require(((a[0]-x)//dx,(a[1]-y)//dy)==(i%nx,i//nx))
            key=len(rows)
            rows.append((i,ordinal,a,b))
            M=(min(a[0],b[0]),min(a[1],b[1]),max(a[0],b[0]),max(a[1],b[1]))
            for u,v in span(M):
                if fast(a,b,bounds(u,v)):refs[v*nx+u].append(key)
    def query(box):
        require(box[0]<=box[2] and box[1]<=box[3])
        wanted={k for i,j in span(box) for k in refs.get(j*nx+i,())}
        return [k for k in sorted(wanted) if fast(*rows[k][-2:],box)]
    return refs,rows,query,bounds,(nx,ny)
def main():
    data=Path(sys.argv[2]).read_bytes()
    digest=sha256(data).hexdigest()
    require(digest=='937446e6330ead780a5dd75f447b54f865eb2597cfe861ff25ccbc4fa3463599' and data.startswith(b'LAB-FEA-ONLY!'))
    levels=[]
    from random import Random
    seed=Random(1500)
    for z in range(4):
        refs,rows,query,bounds,(nx,ny)=build(data,z)
        boxes=[]
        for i in range(15):
            l,d,r,t=bounds(seed.randrange(nx),seed.randrange(ny))
            boxes.extend(((l,d,r,t),(l+1,d+1,r-1,t-1),(r,d,r,t)))
        for c in (0,len(rows)//2,len(rows)-1):
            a,b=rows[c][-2:]
            boxes.append((*b,*b))
        boxes.extend((bounds(-3,-3),bounds(nx+2,ny+2)))
        for box in boxes:
            seen=query(box)
            l,d,r,t=box
            expect=[]
            for k,(_,_,a,b) in enumerate(rows):
                x,y=a; X,Y=b
                if max(x,X)<l or min(x,X)>r or max(y,Y)<d or min(y,Y)>t:continue
                if hit(a,b,box):expect.append(k)
            require(seen==expect)
        # Serialize reference keys, not duplicated geometry; caller must preserve home table.
        sidecar=json.dumps([digest,z,sorted(refs.items())],separators=(',',':')).encode()
        out=Path(sys.argv[3])/f'L{z}.viewportlab'
        if len(sys.argv)==5 and sys.argv[4]=='--verify':
            require(not out.is_symlink() and out.read_bytes()==sidecar)
        else:
            require(len(sys.argv)==4)
            with out.open('xb') as f:f.write(sidecar)
        levels.append(dict(level=z,home_records=len(rows),occupied=len(refs),total_cell_references=sum(map(len,refs.values())),independent_query_matches=len(boxes),index_sha256=sha256(sidecar).hexdigest()))
    print(json.dumps(dict(scope='DETACHED_REFERENCE_INDEX_PRE_DRAW_NOT_CID',release='NO_GO',source_sha256=digest,levels=levels),indent=2))
if __name__=='__main__':main()
