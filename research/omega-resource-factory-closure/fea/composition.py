"""Conservative subset gate for generating FEA cells, not a full format validator."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from random import Random
import json,sys
from fea_records import Feature,cell,records,encode

def verify_feature(level,box,f):
 x,y,X,Y=box
 def inside(p):return x<=p[0]<X and y<=p[1]<Y
 if f.kind==195:
  if level not in (1,2,3):raise ValueError('unsupported point level')
  if f.flags!=7 or not f.label or len(f.points)!=2 or f.points[0]!=f.points[1]:
   raise ValueError('unsupported point profile')
  if not inside(f.points[0]):raise ValueError('point outside physical owner')
 elif 20<=f.kind<=26:
  if level in (2,3) and any(not (x<=a<=X and y<=b<=Y) for a,b in f.points):
   raise ValueError('spill beyond closed owner at coarse level')
  if not inside(f.anchor):raise ValueError('spill-class anchor outside physical owner')
 else:
  raise ValueError('unsupported kind in restricted writer')

def controls():
 box=(10,20,30,40)
 f=Feature(195,7,0,(0,0),0,b'P',((10,20),(10,20)))
 verify_feature(1,box,next(records(encode(f),1))[2])
 spill=replace(f,kind=20,anchor=(11,21),points=((12,22),(35,22)))
 verify_feature(0,box,spill)
 bad=[(0,f),(1,replace(f,points=((10,20),(11,21)))),(1,replace(f,points=((30,20),(30,20)))),
      (1,replace(f,label=b'')),(1,replace(f,flags=2)),(1,replace(spill,anchor=(30,21))),
      (2,spill),(1,replace(spill,kind=182))]
 for l,row in bad:
  try:verify_feature(l,box,row)
  except ValueError:continue
  raise AssertionError('false accept')
 return len(bad)

def stock(path):
 d=Path(path).read_bytes();out=[]
 for l in range(4):
  x,y,_,_,dx,dy,nx,ny=unpack_from('>8i',d,100+76*l)
  o,=unpack_from('>I',d,172+76*l); eligible=[]
  for i in range(nx*ny):
   if unpack_from('>H',d,o+i*10+8)[0]:eligible.append(i)
  samples=Random(501+l).sample(eligible,min(400,len(eligible))); a=b=0
  for i in samples:
   buf,n,*_=cell(d,l,i)
   xx=x+i%nx*dx;yy=y+i//nx*dy;box=(xx,yy,xx+dx,yy+dy)
   for _,_,f in records(buf,n):
    if f.kind!=195 and not 20<=f.kind<=26:continue
    verify_feature(l,box,f)
    a+=f.kind==195;b+=f.kind!=195
  out.append(dict(level=l,cells=len(samples),points=a,spill_class=b))
 return dict(sha256=sha256(d).hexdigest(),levels=out)
if __name__=='__main__':
 print(json.dumps(dict(negative_controls=controls(),stock=[stock(p) for p in sys.argv[1:]]),indent=2))
