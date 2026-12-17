"""Stratified stock storage-choice audit. Does not emit compressed or decoded OEM data."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from random import Random
from struct import unpack_from
import json,sys,zlib
N=300

def run(path):
 d=Path(path).read_bytes(); out=[]
 for level in range(4):
  nx,ny=unpack_from('>II',d,124+76*level)
  start,=unpack_from('>I',d,172+76*level)
  rng=Random(2184+level)
  bins={'raw':[],'packed':[]}; populations=Counter()
  for i in range(nx*ny):
   a,n,c,b=unpack_from('>IIHI',d,start+i*10)
   if not c:continue
   label='raw' if b-a==n else 'packed'
   samples=bins[label]; populations[label]+=1
   if len(samples)<N:samples.append((a,b,n))
   else:
    j=rng.randrange(populations[label])
    if j<N:samples[j]=(a,b,n)
  results={}
  for label,samples in bins.items():
   stats=Counter(); gains=[]
   for a,b,n in samples:
    stored=d[a:b]
    plain=stored if label=='raw' else zlib.decompress(stored)
    if len(plain)!=n:raise ValueError('inconsistent decoded size')
    rebuilt=zlib.compress(plain,9); gain=n-len(rebuilt); gains.append(gain)
    stats['selected_by_positive_gain']+=int(gain>0)
    stats['stock_bytes_equal']+=int(rebuilt==stored)
    if label=='packed':
     stats['stock_packed_size_equal']+=int(len(rebuilt)==len(stored))
   results[label]=dict(sample=len(samples),min_gain=min(gains),max_gain=max(gains),**stats)
  out.append(dict(level=level,populations=populations,results=results))
 return dict(sha256=sha256(d).hexdigest(),levels=out)
if __name__=='__main__':
 print(json.dumps(dict(zlib=zlib.ZLIB_RUNTIME_VERSION,
     items=[run(p) for p in sys.argv[1:]]),indent=2,sort_keys=True))
