"""End-to-end 36ca80ed lab package check; never deploys any payload."""
from pathlib import Path
from zipfile import ZipFile
from tempfile import TemporaryDirectory
from hashlib import sha256
import json, sys, subprocess, os

def need(ok):
    if not ok: raise ValueError('947b scope or content mismatch')

def digest(b):return sha256(b).hexdigest()

def load(p,h,root=''):
    need(digest(p.read_bytes())==h)
    with ZipFile(p) as z:
        members=[k for k in z.namelist() if not k.endswith('/')]
        need(len(members)==len(set(members)) and all(k.startswith(root) for k in members))
        data={k[len(root):]:z.read(k) for k in members}
    lines=data.pop('SHA256SUMS').decode().splitlines()
    need(len(data)==len(lines))
    need({s.split('  ./',1)[1]:s.split('  ./',1)[0] for s in lines}=={k:digest(v) for k,v in data.items()})
    return data

def check(e, data):
    wanted={'CT','CL','RL','RT','CTY','RD','ZONE.CFG','MP0','PDX'}
    need(sorted(wanted)==e['lab_types_including_detached'] and e['lab_type_count_including_detached']==len(wanted))
    need(e['native_accepted']==e['s8_entries']==0 and not e['native_search'] and not e['mountable'])
    need(e['release']=='NO_GO' and e['base_staged_types']==3 and e['address_shards']==11)
    need(e['base_mp0_sha256']==digest(data['baseline/Map.NON_DRIVABLE.mp0lab']))
    files={k:digest(v) for k,v in data.items() if k not in ('SOURCE-LICENSE.txt','README.uk.md','EVIDENCE.json')}
    need(e['payload_sha256']==files and len(files)==73)
    for n in range(11):
        for k in ('CL.zip1.synthetic','CT.zip1.synthetic','RL.zip1.synthetic','RT.zip1.synthetic','RD.lab','CTY.lab'):
            need('address.detached/%d/%s'%(n,k) in files)

def run(lab,delta,factory):
    d=load(lab,'94f76f96d5810c2edd6c577aec1a04cb67eebb28aff4b6e8635946e46dae2cb1','KHARKIV-947b.ADDRESS_EVIDENCE_ONLY/')
    s=load(delta,'fc26f953e6a88f39c1fae5aa15a8f2ac1c6c26b490e5838f9146a950e33ed724')
    need(s['integration/EVIDENCE.json']==d['EVIDENCE.json'])
    e=json.loads(d['EVIDENCE.json']);check(e,d)
    negatives=0
    for key,value in [('native_search',True),('s8_entries',1),('address_shards',12),('lab_type_count_including_detached',12),('lab_types_including_detached',[])]:
        try:check(dict(e,**{key:value}),d)
        except ValueError:negatives+=1
        else:raise ValueError('unexpected promotion')
    with TemporaryDirectory() as t:
        for k,v in d.items():
            if k.startswith('baseline/'): (Path(t)/Path(k).name).write_bytes(v)
        def call(mode,expected):
            r=subprocess.run(['bash',str(factory),'lab-final-execution',mode,t],env=dict(os.environ,PYTHON=sys.executable),capture_output=True)
            need(r.returncode==expected)
            if expected!=2:return json.loads(r.stdout)
        r=call('verify',0);need(r==call('release',3) and not r['release_allowed'] and r['native_accepted']==0)
        for k in sorted(e['new_detached_types']):
            f=Path(t)/k
            cand=next(p for p in d if '.detached/' in p and (Path(p).name.startswith(k+'.') or p.endswith('.pdxlab') and k=='PDX'))
            f.write_bytes(d[cand]);call('verify',2);call('release',2);f.unlink()
    return dict(checks=[len(d),len(s)],receipt=r,invalid_counts_or_promotions_rejected=negatives,actual_detached_injections_rejected=sorted(e['new_detached_types']),source_recompile=False)

if __name__=='__main__':print(json.dumps(run(*map(Path,sys.argv[1:])),sort_keys=True,indent=2))
