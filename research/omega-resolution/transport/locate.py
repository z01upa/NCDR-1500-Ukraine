"""Bounded extraction of stock replay inputs, not a repeat of the static audit."""
from collections import defaultdict
from pathlib import Path
from hashlib import sha256
from ncdr_mac.native_container import parts,inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read
import sys,json
b=Path(sys.argv[1]).read_bytes()
assert sha256(b).hexdigest()=='73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e'
_,r,_,z=parts(b)
refs=defaultdict(list)
for p,(a,c) in enumerate(zip(r,z,strict=True)):
 g=read(inflate(c,a[-2]))
 tags=[]
 for ix in (1,3):
  d=defaultdict(list);s=g['sections'][ix]
  for j in range(0,len(s),3):d[int.from_bytes(s[j:j+2],'little')].append(s[j+2])
  tags.append(d)
 for eid,e in enumerate(g['edges']):
  if sum(f for f,i in e['ends'])!=1:continue
  local=next(i for f,i in e['ends'] if not f);other=next(i for f,i in e['ends'] if f)
  refs[g['coordinates'][local],g['secondary'][other],e['length_word']].append(
    (p,local,eid,e['opaque'].hex(),e['flags']&~0x3000,tags[0][local],tags[1][other]))
answer=[]
for (a,b,n),sources in refs.items():
 for p,i,j,o,f,s,t in sources:
  c=[v for v in refs.get((b,a,n),()) if v[0]!=p]
  if len({v[:2] for v in c})!=2:continue
  ok={v[:2] for v in c if v[3:6]==(o,f,t)}
  if len(ok)==1:
   answer.append(dict(source_parcel=p,source_s5=j,matching_head=list(next(iter(ok))),other_heads=sorted({v[:2] for v in c}-ok)))
print(json.dumps(answer,indent=2))
