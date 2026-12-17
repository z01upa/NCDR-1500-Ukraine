"""Count exact cross-cell continuity in the owner's FEA. No labels or geometry emitted."""
from collections import Counter,defaultdict
from pathlib import Path
import sys, hashlib,struct,json
from fea_records import cell,records
d=Path(sys.argv[1]).read_bytes()
pin=hashlib.sha256(d).hexdigest()
if pin!='c5b602bc7b11b5788b7e7222593f7ec27391e695f563245398ddda5ac5c8e0eb':raise ValueError('stock pin')
out=[]
for l in range(4):
 x,y,X,Y,dx,dy,nx,ny=struct.unpack_from('>8i',d,100+76*l)
 c=Counter();pairs=defaultdict(list)
 for i in range(nx*ny):
  buf,num,*_=cell(d,l,i)
  if not buf and not num: continue
  c['nonempty']+=1
  try: rr=list(records(buf,num))
  except ValueError:
   c['undecodable_cells']+=1;c['undecoded_declared']+=num; continue
  c['read']+=num
  left=x+i%nx*dx; bottom=y+i//nx*dy
  right=left+dx;top=bottom+dy
  for _,__,r in rr:
   pts=r.points
   if not all(left<=a<=right and bottom<=b<=top for a,b in pts):
    c['outside_closed']+=1
    c['outside_kind_'+str(r.kind)]+=1
    dist=max(max(left-a,a-right,bottom-b,b-top) for a,b in pts)
    c['max_overhang']=max(c['max_overhang'],dist)
    c['outside_by_one']+=dist==1
    c['outside_reencoded_identical']+=__import__('fea_records').encode(r)==buf[_:__]
    c['outside_present_interior']+=any(left<a<right and bottom<b<top for a,b in pts)
    continue
   if len(pts)<2 or pts[0]==pts[-1] or not r.label:continue
   for (u,v),(a,b) in ((pts[0],pts[1]),(pts[-1],pts[-2])):
    if not(left<a<right and bottom<b<top):continue
    if (u in (left,right))==(v in (bottom,top)):continue
    if not (x<u<x+nx*dx and y<v<y+ny*dy):continue
    pairs[u,v,r.kind,r.subtype,r.label].append((i,a,b,r.anchor))
 for (u,v,*_),p in pairs.items():
  if len(p)!=2 or len({t[0] for t in p})!=2:
   c['not_unique_opposite_pair']+=1;continue
  (i,a,b,h),(j,e,f,k)=p
  c['unique_cross_border_pair']+=1
  if h==k:c['anchor_equal']+=1
  if abs(i-j)==1 and nx>1:
   den=abs(e-a);err=abs((v-b)*(e-a)-(u-a)*(f-b))
  elif abs(i-j)==nx:
   den=abs(f-b);err=abs((u-a)*(f-b)-(v-b)*(e-a))
  else:raise ValueError('non-neighbor')
  if not den:raise ValueError('invalid normal')
  if err==0:key='collinear'
  elif 2*err==den:key='half'
  elif 2*err<den:key='below_half'
  elif err<den:key='between_half_and_one'
  else:key='at_least_one'
  c[key]+=1
 out.append(dict(level=l,counts=c))
 print(l,dict(c),file=sys.stderr,flush=True)
print(json.dumps(dict(stock_sha256=pin,levels=out,scope='Independent readback; seam residual vs immediate adjacent chord, not proof of original source path, quantizer or renderer',release='NO_GO'),sort_keys=True,indent=2))
