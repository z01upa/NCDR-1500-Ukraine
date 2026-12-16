import json,sys
from pathlib import Path
from tools.NCDR224_INDEPENDENT_VERIFIER import read
from tools.PARCEL_PROVENANCE_VALIDATOR import table,row_at,inflate,sha
p=Path(sys.argv[1])
t=json.load(sys.stdin)
assert t['source_file_sha256']==sha(p.read_bytes()) and t['delivery_mode']=='file-exact'
assert t['return_value']==0 and not t['next_boundary']
_,catalogue,_=table(p)
rr=t['route_output']['rows']; keys=[r['key'] for r in rr]
assert [keys[0],keys[-1]]==t['endpoint_keys']
local=[]
for e in t['physical_file_requests']:
 if e.get('ordinal')!=11: continue
 m,packed=row_at(p,catalogue,11)
 raw=inflate(packed,m['raw_size'])
 assert not e['payload_changed'] and e['provided_RAM_sha256']==sha(raw)==e['raw_sha256']
 assert e['sha256']==sha(packed) and e['offset']==m['offset'] and e['size']==len(packed)
 local.append(raw)
assert local
g=read(local[0]); assert all(raw==local[0] for raw in local)
target={45096&4095,45095&4095}
[e]=[e for e in g['edges'] if not any(x[0] for x in e['ends']) and {x[1] for x in e['ends']}==target]
[i]=[i for i in range(1,len(keys)) if keys[i-1:i+1]==[45096,45095]]
assert rr[i]['operand']==e['length_word']
print(json.dumps(dict(variant=p.name,sha256=sha(p.read_bytes()),rows=len(rr),exact_local_hop=keys[i-1:i+1],same_xy=len({g['coordinates'][k] for k in target})==1,operand=rr[i]['operand'],native_record_sha256=rr[i]['record_sha256'])))
