"""Independently validate the frozen 3/8 lab profiles without raising any release gate."""
import hashlib
import json
import sys
from pathlib import Path
LEGACY={'MP0','CTY','ZONE.CFG'}
STRUCT=LEGACY|{'CT','CL','RT','RL','RD'}
MISSING={'FEA','PDX','IOF','IL'}
def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
def guard(m):
    rr=m['resources']
    if set(rr)!=STRUCT|MISSING: raise ValueError('resource universe')
    if tuple(m[x] for x in ('original_strict','structural_dev','native','address_to_road','release'))!=(3,8,0,False,'NO_GO'):
        raise ValueError('status')
    for field,want in [('old_strict',LEGACY),('new_structural',STRUCT)]:
        if {k for k,v in rr.items() if v[field] is True}!=want:raise ValueError(field)
    for k,v in rr.items():
        for field in ('s8_iof_il_link_verified','native_accepted','full_compile_verified'):
            if v[field] is not False:raise ValueError(field)
        expected='two_equal_pinned_builds_not_source_recompile' if k in STRUCT else 'not_applicable'
        if v['staging_replay']!=expected: raise ValueError('staging proof')
def check(m,a,b):
    guard(m)
    p,q=a/'SINGLE_REVISION.json',b/'RECEIPT.json'
    for file,key in [(p,'legacy_receipt'),(q,'structural_receipt')]:
        if sha(file)!=m['verification_basis'][key]:raise ValueError('receipt hash')
    legacy=json.loads(p.read_text())['resources']
    newer=json.loads(q.read_text())['files']
    old={k:(v['artifact'],v['sha256']) for k,v in legacy.items() if 'artifact' in v}
    name={k:f'Address.NON_DRIVABLE.{k.lower()}lab' for k in STRUCT-{'MP0','ZONE.CFG'}}
    name.update({'MP0':'Map.NON_DRIVABLE.mp0lab','ZONE.CFG':'ZONE.CFG.disabled'})
    if set(old)!=LEGACY or set(name.values())!=set(newer):raise ValueError('membership')
    for k,(f,h) in old.items():
        if sha(a/f)!=h or h!=newer[name[k]]:raise ValueError('legacy/shared bytes '+k)
    for k,f in name.items():
        if sha(b/f)!=newer[f]:raise ValueError('structural bytes '+k)
    return {'legacy':len(old),'structural':len(newer),'native':0,'shared_unchanged':len(old),'release':'NO_GO'}
if __name__=='__main__':
    m,a,b=map(Path,sys.argv[1:])
    print(json.dumps(check(json.loads(m.read_text()),a,b)))
