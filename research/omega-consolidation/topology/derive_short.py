from pathlib import Path
import hashlib,json,struct,sys,zlib
from tools.PARCEL_PROVENANCE_VALIDATOR import table,row_at,inflate,sha
from tools.NCDR224_INDEPENDENT_VERIFIER import read
from tools.NCDR224_NATIVE_PARCEL_WRITER import encode_s0_runs

base,out=map(Path,sys.argv[1:])
data=base.read_bytes()
_,rows,_=table(base)
manifest=json.loads(base.with_name('CORRIDOR.json').read_text())
case=manifest['cases'][0]
assert any(x['file']==base.name and x['sha256']==sha(data) for x in case['controls'].values())
case['controls']={}
n=len(rows)//24
for variant in range(6):
 same=bool(variant&1)
 for w in ([1,-1] if variant==5 else [1] if variant>=2 else [0,1,2,3,103,-1]):
  if w==-1 and not same:continue
  cat=bytearray()
  body=bytearray()
  for k in range(n):
   m,p=row_at(base,rows,k)
   raw=inflate(p,m['raw_size'])
   if k==11:
    g=read(raw); edge=g['edges'][15]
    assert edge['length_word']==103
    s=list(g['sections']); es=bytearray(s[5]);struct.pack_into('<I',es,15*14+10,max(w,0));s[5]=bytes(es)
    counts=[count for _,count in g['index']]
    if variant>=2:
     for eid in (2,3,15,17):
      assert not g['edges'][eid]['flags'] & 0x3000
      struct.pack_into('<HHBB',es,14*eid,0,0,255,255) if variant<4 else struct.pack_into('<HHBB',es,14*eid,0x0300,0,0,0)
     s[5]=bytes(es)
    if w==-1:
     del es[15*14:16*14];s[5]=bytes(es);counts[5]-=1
     n4=bytearray()
     for node in g['nodes'].values():
      refs=node['refs']; prefix=node['prefix']; assert len(prefix)==2
      kept=[(r-(r>15),i) for i,r in enumerate(refs) if r!=15]
      assert kept
      flags=sum(((prefix[0]>>(4+i))&1)<<(4+j) for j,(_,i) in enumerate(kept))
      idxs=[r for r,_ in kept]+[0]*(4-len(kept))
      n4.extend(struct.pack('<BB4H',flags|len(kept),prefix[1],*idxs))
     s[4]=bytes(n4)
    if same:
     keys=sorted(i for ex,i in edge['ends'] if not ex)
     assert len(keys)==2 and keys[1]==keys[0]+1
     pts=list(g['coordinates']);pts[keys[1]]=pts[keys[0]]
     assert pts==sorted(pts,key=lambda xy:xy[0])
     s[0]=encode_s0_runs([[p] for p in pts])
    off=46;idx=bytearray()
    for section,count in zip(s,counts,strict=True):
     idx+=struct.pack('<HH',off,count);off+=len(section)
    raw=bytes(idx)+raw[44:46]+b''.join(s)
    assert len(read(raw)['edges'])==counts[5]
    if w>=0:assert read(raw)['edges'][15]['length_word']==w
    p=zlib.compress(raw,9)
   q=114+24*k
   cat+=data[q:q+16]+struct.pack('<IHH',114+28*n+len(body),len(raw),len(p))
   body+=p
  blob=data[:114]+cat+data[114+24*n:114+28*n]+body
  key=f'{variant}.{w}'
  fn=f'{key}.NON_DRIVABLE_FIXTURE.mp0lab'
  (out/fn).write_bytes(blob)
  case['controls'][key]={'file':fn,'sha256':sha(blob)}
(out/'CORRIDOR.json').write_text(json.dumps(manifest,indent=2))
