"""Known final/parent hashes; the accepted gate names simulate a stale prior manifest."""
import json,hashlib,sys
from pathlib import Path
from reuse import PROOF,INDEPENDENT,compare
r=json.loads(Path(sys.argv[1]).read_bytes())
old={k:hashlib.sha256(k.encode()).hexdigest() for d,fields in PROOF.values() for k in fields.split()}
old.update(geometry=r['geometry_sha256'],metric=r['metric_sha256'],final_mp0=r['metric_sha256'])
new=dict(old,final_mp0=r['candidate_sha256'])
same=compare(new,new,PROOF)
diff=compare(old,new,PROOF)
missing=compare(new,dict(new,final_mp0=None),PROOF)
assert all(v=='UNCHANGED' for v in same['disposition'].values())
assert {g for g,v in diff['disposition'].items() if v=='UNCHANGED'}==INDEPENDENT
assert list(diff['disposition'].values()).count('IDENTITY_CHANGED')==7
assert list(missing['disposition'].values()).count('IDENTITY_MISSING')==7
print(json.dumps(dict(release='NO_GO',same=same['disposition'],changed=diff['disposition'],
    unset=missing['disposition'],final_mp0=r['candidate_sha256']),sort_keys=True,indent=2))
