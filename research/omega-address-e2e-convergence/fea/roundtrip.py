"""Verify record writer against stock expanded FEA bytes; no OEM bytes emitted."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import json,sys
from fea_records import cell,records,encode

def run(p):
 data=p.read_bytes(); out=[]
 for level in range(4):
  nx,ny=unpack_from('>II',data,124+76*level)
  off,=unpack_from('>I',data,172+76*level)
  kinds=Counter(); totals=Counter()
  for index in range(nx*ny):
   if not unpack_from('>H',data,off+index*10+8)[0]:continue
   buf,n,*_=cell(data,level,index)
   rebuilt=bytearray()
   for a,b,f in records(buf,n):
    encoded=encode(f)
    if encoded!=buf[a:b]:raise ValueError(f'writer mismatch level {level} cell {index} offset {a}')
    rebuilt.extend(encoded); kinds[f.kind]+=1
   if rebuilt!=buf:raise ValueError('whole expanded payload mismatch')
   totals.update(cells=1,expanded_bytes=len(buf),records=n)
  out.append(dict(level=level,by_kind=kinds,**totals))
 return dict(sha256=sha256(data).hexdigest(),levels=out)
if __name__=='__main__':print(json.dumps([run(Path(p)) for p in sys.argv[1:]],indent=2))
