"""Compare normalized, independently reviewed original and candidate event logs.
No hardware API. NEVER grants acceptance. A recording's authenticity cannot be
established from logs alone. No provider or object identities are manufactured.
"""
from pathlib import Path
from hashlib import file_digest
import json, argparse, re

STEPS=('open','read','register','version','address','close')
def need(value,reason):
    if not value: raise ValueError(reason)

def sha(path):
    with path.open('rb') as f:return file_digest(f,'sha256').hexdigest()

def audit(doc,role,image_hash,recording_hash):
    need(doc['role']==role and doc['image_sha256']==image_hash,'revision')
    need(doc['recording_sha256']==recording_hash,'recording')
    need(doc['environment'] in ('NCDR1500','WinCE2.12_SH4_stock'),'unsupported environment')
    need(doc['stationary'] is True and doc['unmodified'] is True,'not stock/stationary')
    events=doc['events']
    need(len(events)==12,'two cycles expected')
    last=-1
    versions=[]; results=[]; sessions=set()
    for n in (0,6):
        segment=events[n:n+6]
        first=segment[0]
        need(first['open_mode']==('cold' if n==0 else 'reopen'),'wrong open mode')
        need(first['session'] and first['session'] not in sessions,'session reuse')
        sessions.add(first['session'])
        for step,e in zip(STEPS,segment):
            need(e['event']==step and e['success'] is True,step+' failed/out of order')
            need(type(e['offset']) is int and e['offset']>last,'recording offsets')
            last=e['offset']
            need(e['session']==first['session'] and e['provider'] and e['provider']==first['provider'],'provider continuity')
        _,read,reg,ver,addr,_=segment
        need(read['resource']=='MP0' and read['bytes_read']>0 and read['mp0_sha256']==doc['mp0_sha256'],'resource read')
        need(re.fullmatch('[0-9a-f]{64}',doc['mp0_sha256']),'MP0 identity')
        need(reg['identity'] and reg['identity']==ver['identity']==addr['identity'],'database identity')
        need(ver['source']=='registered_provider' and ver['value'] is not None,'version source')
        need(addr['source']=='stock_menu' and addr['match'] and addr['match']==doc['expected_address'],'address mismatch')
        versions.append(ver['value']); results.append(addr['match'])
    need(versions[0]==versions[1] and results[0]==results[1],'reopen changed result')
    return dict(role=role,consistent_cycles=2,review='REQUIRES_MANUAL_PROVENANCE_REVIEW',native_accepted=False)

def compare(original,candidate):
    for field in ('image_sha256','recording_sha256','mp0_sha256'):
        need(original[field]!=candidate[field],'same input '+field)
    need(original['environment']==candidate['environment'],'environment changed')
    need(original['setup_sha256']==candidate['setup_sha256'] and re.fullmatch('[a-f0-9]{64}',original['setup_sha256']),'setup changed')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for role in ('original','candidate'):
        p.add_argument('--'+role,nargs=3,type=Path,metavar=('JSON','ISO','RECORDING'),required=role=='original')
    a=p.parse_args()
    try:
        output=[]; docs=[]
        for role,group in vars(a).items():
            if not group:continue
            log,iso,record=group
            doc=json.loads(log.read_text()); docs.append(doc)
            need(record.stat().st_size>0 and iso.stat().st_size>0,'empty input')
            output.append(audit(doc,role,sha(iso),sha(record)))
        if len(docs)==2:compare(*docs)
        print(json.dumps(dict(release='NO_GO',traces=output)))
    except (KeyError,TypeError,ValueError,OSError) as exc:
        p.exit(2,'incomplete or inconsistent capture: '+str(exc)+'\n')
