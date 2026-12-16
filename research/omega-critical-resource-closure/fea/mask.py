from collections import Counter, defaultdict
import struct,sys,json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent/'../../omega-compiler-completion/fea'))
import fea_records as f

def check(path):
 d=Path(path).read_bytes()
 h=100+76*2
 cols,rows,_,bits=struct.unpack_from('>4I',d,h+24)
 if bits!=2: raise ValueError('expected two scale slots')
 points=defaultdict(list)
 masks=Counter()
 first=Counter(); other=Counter()
 for i in range(cols*rows):
  b,n,*_=f.cell(d,2,i)
  for a,end,r in f.records(b,n):
   if not 1<=r.mask<4: raise ValueError('outside two-slot mask')
   if r.kind==195:
    points[r.points[0]].append((r.mask,r.label))
    masks[r.mask]+=1
    if a==0:first[r.mask]+=1
   elif r.mask==2: other[r.kind]+=1
 classes=Counter()
 for group in points.values():
  for m,label in group:
   if m==2:
    classes['matching' if (1,label) in group else 'different' if any(x==1 for x,y in group) else 'no_partner']+=1
 return dict(name=Path(path).stem,masks=dict(masks),first=dict(first),partners=dict(classes), nonpoint_mask2=dict(other))
if __name__=='__main__':
 print(json.dumps([check(name) for name in sys.argv[1:]],indent=2,sort_keys=True))
