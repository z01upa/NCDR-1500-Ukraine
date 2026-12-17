"""Analyze original cell ownership without exporting geometry. Core samples are four largest cells."""
from pathlib import Path
from collections import Counter
from fractions import Fraction
import hashlib,struct,json,sys
from fea_records import cell,records
def sha(p):return hashlib.sha256(p).hexdigest()
if not __debug__:raise RuntimeError('assertions required')
d=Path(sys.argv[1]).read_bytes()
assert sha(d)=='c5b602bc7b11b5788b7e7222593f7ec27391e695f563245398ddda5ac5c8e0eb'
def inside(p,box): return all(box[k]<=p[k]<box[k+2] for k in range(2))
def crossing(a,b,box):
 lo,hi=Fraction(0),Fraction(1)
 if a==b:return False
 for k in range(2):
  v=b[k]-a[k]
  if not v:
   if not box[k]<a[k]<box[k+2]:return False
  else:
   beg,end=sorted(Fraction(box[j]-a[k],v) for j in (k,k+2));lo=max(lo,beg);hi=min(hi,end)
 return hi>lo
out=[]
for l,i in enumerate([180534,78924,3130,180]):
 x,y,X,Y,dx,dy,nx,ny=struct.unpack_from('>8i',d,100+76*l)
 ix,iy=i%nx,i//nx
 center=(x+ix*dx,y+iy*dy,x+(ix+1)*dx,y+(iy+1)*dy)
 q,n,*_=cell(d,l,i)
 rr=list(records(q,n)); kinds=Counter(f.kind for _,__,f in rr)
 neighbors=[]; blocked=0
 def shape(f):return (f.kind,f.subtype,min(f.points,tuple(reversed(f.points))))
 for a in range(max(0,ix-1),min(nx,ix+2)):
  for b in range(max(0,iy-1),min(ny,iy+2)):
   if (a,b)==(ix,iy):continue
   buf,k,*_=cell(d,l,b*nx+a)
   try:neighbors.append((a,b,[(buf[p:t],shape(f),f) for p,t,f in records(buf,k)]))
   except ValueError:blocked+=1
 counts=Counter()
 for a,b,f in rr:
  counts['anchor_in_center']+=inside(f.anchor,center)
  if all(inside(p,center) for p in f.points):continue
  counts['any_vertex_outside_halfopen']+=1
  counts['every_vertex_inside_closed_cell']+=all(all(center[k]<=pt[k]<=center[k+2] for k in range(2)) for pt in f.points)
  counts['upper_boundary_contacts']+=any(pt[0]==center[2] or pt[1]==center[3] for pt in f.points)
  seam={pt for pt in (f.points[0],f.points[-1]) if pt[0] in (center[0],center[2]) or pt[1] in (center[1],center[3])}
  counts['seam_endpoint_matches_same_typed_label_distinct_neighbor_shape']+=bool(seam) and bool(f.label) and any((g.kind,g.subtype,g.label)==(f.kind,f.subtype,f.label) and s!=shape(f) and set((g.points[0],g.points[-1])).intersection(seam) for j,k,rows in neighbors for raw,s,g in rows)
  hits=[]
  for j,k,rows in neighbors:
   box=(x+j*dx,y+k*dy,x+(j+1)*dx,y+(k+1)*dy)
   if any(crossing(p,t,box) for p,t in zip(f.points,f.points[1:])):hits.append((j,k,rows))
  counts['crosses_neighbor_interior']+=bool(hits)
  counts['crosses_all_neighbor_interiors_with_exact_record_copy']+=bool(hits) and all(any(raw==q[a:b] for raw,s,g in rows) for j,k,rows in hits)
  counts['crosses_any_neighbor_interior_with_same_shape']+=any(any(shape(f)==s for raw,s,g in rows) for j,k,rows in hits)
  counts['crosses_any_neighbor_interior_without_same_shape']+=any(not any(shape(f)==s for raw,s,g in rows) for j,k,rows in hits)
 out.append(dict(level=l,cell=i,declared_and_parsed_records=n,logical_cell_sha256=sha(q),types=kinds,neighbor_cells_decoded=len(neighbors),neighbor_cell_decode_failures=blocked,counts=counts))
print(json.dumps(dict(scope='ORIGINAL_OWNER_STOCK_SAMPLED_FEATURE_MEMBERSHIP_NOT_RENDERER',fea_sha256=sha(d),levels=out),indent=2,sort_keys=True))
