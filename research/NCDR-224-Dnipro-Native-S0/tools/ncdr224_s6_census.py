import hashlib,json,struct,sys
from pathlib import Path
from collections import Counter
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from tools.PARCEL_PROVENANCE_VALIDATOR import table,row_at,inflate,file_sha
p=Path(sys.argv[1]);_,rows,boxes=table(p); count=Counter(); examples=[]
with p.open('rb') as f:
 for i in range(len(boxes)):
  offset,raw_n,n=struct.unpack_from('<IHH',rows,24*i+16)
  f.seek(offset)
  raw=inflate(f.read(n),raw_n)
  offsets,counts=zip(*struct.iter_unpack('<HH',raw[:44]))
  count[f'edge_{bool(counts[5])}_s6_{bool(counts[6])}']+=1
  if counts[5] and not counts[6] and len(examples)<6:
   examples.append(dict(index=i,S5=counts[5],S6=counts[6],bounds=boxes[i],sha256=hashlib.sha256(raw).hexdigest(),S6_offset=offsets[6],S7_offset=offsets[7]))
print(json.dumps(dict(file=p.name,sha256=file_sha(p),block_count=len(boxes),counts=count,examples=examples),indent=2))
