"""Detached local payload test. No synthesized geometric offsets, no traffic semantics."""
from tools.NCDR224_NATIVE_PARCEL_WRITER import encode_s0_runs
from tools.NCDR224_INDEPENDENT_VERIFIER import read
from decimal import Decimal
from vincenty import metres
from pathlib import Path
import struct, csv, hashlib, json,sys
from collections import defaultdict
if not __debug__:raise RuntimeError('assertions required')
missing,plan=map(Path,sys.argv[1:])
assert hashlib.sha256(missing.read_bytes()).hexdigest()=='35ebf603bf9b1e25fa0c0e5491676f0606a37280f10d6d66479d048cf5479c19'
assert hashlib.sha256(plan.read_bytes()).hexdigest()=='842585d7cde328e1803c177a6602dfe78cd197e7415147ad9f77e028c614bd3f'
want=set(map(tuple,json.loads(plan.read_bytes())['conditional_source_keys']))
src={}
graph={}
for r in csv.DictReader(missing.read_text(encoding='utf-8-sig').splitlines()):
 k=int(r['way_id']),int(r['segment_index_0'])
 if k not in want:continue
 ids=tuple(int(r['node_'+t]) for t in 'ab')
 for n,t in zip(ids,'ab'):
  p=tuple(Decimal(r[z+'_'+t]) for z in ('lon','lat'))
  assert src.setdefault(n,p)==p
 graph[k]=ids
assert set(graph)==want
xy={n:tuple(round(i*100000) for i in pt) for n,pt in src.items()}
ids=sorted(src,key=lambda n:(xy[n],n))
idx={n:i for i,n in enumerate(ids)}
packed=encode_s0_runs([[xy[n]] for n in ids])
inc=defaultdict(list)
s5=bytearray()
words=[]
pairs=list(graph.values())
for j,(a,b) in enumerate(pairs):
 assert a!=b
 for side,n in enumerate((a,b)):inc[n].append((j,side))
 mm=round(metres(src[a],src[b])*1000)
 w=(mm*3937+600000)//1200000
 assert 0<w<1<<24
 words.append(w)
 s5.extend(struct.pack('<HHBBHHI',0,0,255,255,idx[a],idx[b],w))
s4=bytearray()
for n in ids:
 refs=inc[n]
 assert 1<=len(refs)<=4
 head=len(refs)|sum(side<<(4+i) for i,(_,side) in enumerate(refs))
 s4.extend(struct.pack('<BB4H',head,0,*([j for j,_ in refs]+[0]*(4-len(refs)))))
secs=[packed,b'',b'',b'',s4,s5]+[b'']*5
counts=[len(ids),0,0,0,len(ids),len(graph)]+[0]*5
offset=46; directory=bytearray()
for s,count in zip(secs,counts,strict=True):
 directory.extend(struct.pack('<HH',offset,count));offset+=len(s)
assert offset<=65535
raw=bytes(directory)+bytes(2)+b''.join(secs)
g=read(raw)
assert g['coordinates']==[xy[n] for n in ids]
assert [tuple(ids[i] for foreign,i in e['ends'] if not foreign) for e in g['edges']]==pairs
assert [e['length_word'] for e in g['edges']]==words
for i,n in enumerate(ids):
 assert g['nodes'][i]['refs']==[j for j,_ in inc[n]]
cases=[j for j,(a,b) in enumerate(pairs) if xy[a]==xy[b]]
rejected=0
for j in cases:
 bad=bytearray(raw)
 off=g['index'][5][0]+14*j+6
 bad[off+2:off+4]=bad[off:off+2]
 try:read(bad)
 except (ValueError,KeyError):rejected+=1
assert rejected==len(cases)
print(json.dumps(dict(release='NO_GO',scope='detached structural payload of omitted occurrences only; no join, no stock routing, no presumed legal turns',logical_source_edges=len(pairs),distinct_source_nodes=len(ids),same_quantized_edges=len(cases),mutated_key_merge_rejected=rejected,collapsed_edge_word_range=[min(words[j] for j in cases),max(words[j] for j in cases)],payload_bytes=len(raw),payload_sha256=hashlib.sha256(raw).hexdigest()),indent=2))
