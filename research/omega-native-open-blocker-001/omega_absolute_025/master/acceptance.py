"""Carry forward exact, evidence-pinned 31/17 acceptance crosswalk; no automatic promotion."""
import hashlib,json
from pathlib import Path
PIN="02445f3766d6b49f6b1e1408c6c8fecb08bb7935cb3bf027fbc2dc07084dc965"
def file_sha(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def matrix(base):
    base=Path(base);path='research/omega-native-open-blocker-001/omega_absolute_008/release-engineering/ACCEPTANCE-008.json'
    if file_sha(base/path)!=PIN:raise ValueError('historical acceptance bytes changed')
    orig=json.loads((base/path).read_text());cross=orig['historical_crosswalk'];old={r['former_gate']:r for r in cross}
    if len(orig['gates'])!=31 or set(old)!=set(range(1,18)):raise ValueError('gate matrix mismatch')
    for r in orig['input_receipts'].values():
        if file_sha(base/r['path_at_base'])!=r['sha256']:raise ValueError('historical evidence mismatch: '+r['path_at_base'])
    rows={}
    for k,row in sorted(orig['gates'].items()):
        linked=[r for r in cross if k in r['related_new_gates']]
        # Crosswalk-derived prerequisites only; omitted dependencies are unknown, not waived.
        p=sorted({i for r in linked for i in r['former_prerequisites']})
        deps=sorted({r['former_gate'] for r in cross if any(v['former_gate'] in r['former_prerequisites'] for v in linked)})
        ids=row['scoped_evidence_ids']+row['nearby_nonqualifying_evidence_ids']
        rows[k]={**row,'id':k,'previous_status':row['status'],'current_status':row['status'],'experiment_requirement':row['required_observation'],'new_qualifying_result':False,'lab_results_do_not_promote':True,
                 'actual_result':row['scope'] or 'No qualifying session or new independently attested gate receipt in this campaign.',
                 'historical_prerequisite_gate_ids':p,'historical_dependent_gate_ids':deps,
                 'mapped_historical_gate_ids':[r['former_gate'] for r in linked],
                 'blocker':'Full criterion not demonstrated; require original observation and independent positive/negative replay.',
                 'evidence':{i:orig['input_receipts'][i] for i in ids},'independent_check':'Rehash evidence bytes below and confirm recorded scope; perform the specified observation in the required context before any status change.'}
    return {'schema':'omega025-acceptance/v1','historical_contract':{'path':path,'sha256':PIN},'status':'BLOCKER 001 / NO_GO','historical_crosswalk':cross,'gates':rows,'release':False,'iso':False,'driving':False,'physical_gates_confirmed':0,'new_full_gates':0,'limited_historical_passes':sorted(k for k,r in rows.items() if r['current_status']=='passed_scoped')}
