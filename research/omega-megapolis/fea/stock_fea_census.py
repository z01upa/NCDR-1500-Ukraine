"""Owner-local read-only census; emits counts and hashes, never OEM bytes."""
import collections,hashlib,json,sys,struct,zlib
from pathlib import Path
if not __debug__:raise RuntimeError('assertions required')
d=Path(sys.argv[1]).read_bytes(); digest=hashlib.sha256(d).hexdigest()
assert digest=='c5b602bc7b11b5788b7e7222593f7ec27391e695f563245398ddda5ac5c8e0eb'
assert d.startswith(b'(*$SIEMENS&^)') and struct.unpack_from('>I',d,88)[0]==4
out=[]
for l in range(4):
 x,y,X,Y,dx,dy,nx,ny,*_,p=struct.unpack_from('>19i',d,100+76*l)
 end=p+10*(nx*ny+1)
 lim=struct.unpack_from('>I',d,100+76*(l+1)+72)[0] if l<3 else len(d)
 assert ((X-x)//dx+1,(Y-y)//dy+1)==(nx,ny)
 assert struct.unpack_from('>I',d,p)[0]==end and struct.unpack_from('>I',d,end-10)[0]==lim
 counts=collections.Counter()
 maximum=0; largest=None
 for i in range(nx*ny):
  a,n,k,b=struct.unpack_from('>IIHI',d,p+10*i)
  assert end<=a<=b<=lim
  if not n:
   assert a==b and not k
   continue
  assert a<b and 0<k and n<=4*1024*1024
  counts['records_declared']+=k
  counts['nonempty']+=1;counts['logical_bytes']+=n
  counts['larger_than_4096']+=n>4096;largest_n=n>maximum;maximum=max(maximum,n)
  if b-a==n:
   counts['equal_length_spans']+=1
   q=d[a:b]
  else:
   z=zlib.decompressobj()
   q=z.decompress(d[a:b],n+1)
   assert z.eof and not z.unused_data and not z.unconsumed_tail and len(q)==n
   counts['zlib_streams']+=1
  if largest_n:largest=dict(cell=i,logical_bytes=n,packed_bytes=b-a,records_declared=k,sha256=hashlib.sha256(q).hexdigest())
  if len(q)>=17 and q[:2]==bytes((125,3)):
   ax,ay=struct.unpack_from('>ii',q,8)
   counts['type125_subtype3_first']+=1
   ix,iy=(ax-x)//dx,(ay-y)//dy
   counts['type125_subtype3_first_xy_inside_cell']+=(ix,iy)==(i%nx,i//nx)
   counts['xy8_yfast_match']+=(ix,iy)==(i//ny,i%ny)
   counts['xy8_xfast_reversed_y_match']+=(ix,iy)==(i%nx,ny-1-i//nx)
   counts['xy8_outside_overall_grid']+=not(0<=ix<nx and 0<=iy<ny)
 out.append(dict(level=l,grid=[nx,ny],pitch=[dx,dy],max_cell_logical_bytes=maximum,largest=largest,counts=dict(counts)))
print(json.dumps(dict(scope='PINNED_OWNER_STOCK_GRID_AND_PAYLOAD_CENSUS_ONLY',file_bytes=len(d),sha256=digest,levels=out),indent=2,sort_keys=True))
