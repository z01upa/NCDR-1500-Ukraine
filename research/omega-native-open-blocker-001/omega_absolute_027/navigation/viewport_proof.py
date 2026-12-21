"""Independent exhaustive spatial control, including strokes whose owner/ends are outside a view."""
import argparse,hashlib,json,sys
from fractions import Fraction
from pathlib import Path
from view_027 import View,render,digest
def slab(s,r):
    x,y,u,v=s;t0,t1=0,1
    for p,d,lo,hi in ((x,u-x,r[0],r[2]),(y,v-y,r[1],r[3])):
        if d==0:
            if not lo<=p<=hi:return False
            continue
        a,b=sorted((Fraction(lo-p,d),Fraction(hi-p,d)))
        t0=max(t0,a);t1=min(t1,b)
        if t0>t1:return False
    return True
def proof(base,cells,index,output=None):
    sys.path.insert(0,str(Path(base)/'research/omega-native-open-blocker-001/omega_absolute_026/navigation'))
    from read_strokes import cells as reread
    cells=Path(cells);m=json.loads((cells/'manifest.json').read_bytes());path=cells/'TYPE20.NON_DRIVABLE.labparts'
    results=[]
    # Each chosen class denotes an actual recorded physical diagonal or long stroke;
    # midpoint window purposefully sees roads passing through, not just endpoints.
    sample={};both=[];ox,oy=m['origin_e5'];w=m['width']
    for c,i,(x,y,u,v) in reread(path,m):
        dx,dy=u-x,v-y
        if max(abs(dx),abs(dy))<24:continue
        c2=(u-ox)//512+w*((v-oy)//512)
        if c2==c:continue
        box=((x+u)//2-2,(y+v)//2-2,(x+u)//2+2,(y+v)//2+2)
        if any((j-oy)//512*w+(k-ox)//512==c for j in (box[1],box[3]) for k in (box[0],box[2])):continue
        k=(dx>=0,dy>=0)
        if k not in sample:sample[k]=box
        if len(sample)==4:break
    if len(sample)!=4:raise ValueError('expected all four physical quadrants')
    boxes=list(sample.values());x,y=boxes[0][:2];boxes.extend([(x-512,y-512,x+512,y+512),(ox-20,oy-20,ox-15,oy-15),(x,y,x,y)])
    controls=[[] for _ in boxes]
    for owner,i,shape in reread(path,m):
        x,y,u,v=shape;bounds=(min(x,u),min(y,v),max(x,u),max(y,v))
        for j,box in enumerate(boxes):
            if bounds[2]<box[0] or bounds[3]<box[1] or bounds[0]>box[2] or bounds[1]>box[3]:continue
            if slab(shape,box):controls[j].append((owner,i,shape))
    with open(index,'rb') as idx,path.open('rb') as b:
        view=View(idx,b)
        if digest(path)!=view.pin:raise ValueError('mixed physical inputs')
        for j,(box,expected) in enumerate(zip(boxes,controls)):
            got,stats=view.query(box)
            if got!=expected:raise ValueError('viewport drops or adds physical geometry')
            owner_misses=sum(not ((ox+(c%w+1)*512-1)>=box[0] and (ox+c%w*512)<=box[2] and (oy+(c//w+1)*512-1)>=box[1] and (oy+c//w*512)<=box[3]) for c,i,s in got)
            stats.update(bbox=box,home_cell_only_would_miss=owner_misses,selection_sha256=hashlib.sha256(json.dumps(got,separators=(',',':')).encode()).hexdigest());results.append(stats)
            if output and j==4:render(got,box,output)
    if any(r['home_cell_only_would_miss']<1 or r['both_ends_outside']<1 for r in results[:4]):raise ValueError('cross-cell counterexample absent')
    return dict(schema='o27/viewport-proof/v1',profile=m['profile'],wire_sha256=digest(path),index_sha256=digest(index),cases=results,closed_boundaries=True,exhaustive_comparator='rational slab clipping all physical FEA strokes',native_atlas=False,road_permissions=0)
if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('base');a.add_argument('cells');a.add_argument('index');a.add_argument('--png');q=a.parse_args();print(json.dumps(proof(q.base,q.cells,q.index,q.png),indent=2,sort_keys=True))
