#!/usr/bin/env python3
"""Verify platform evidence at rest; JSON stdout, no emulator/target access."""
import argparse, hashlib, json, sys
from pathlib import Path

def verify_platform(directory=None, repository=None):
    p=Path(directory or Path(__file__).parent)
    def j(n):return json.loads((p/n).read_bytes())
    def sha(q):
        with q.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
    def need(v,why):
        if not v:raise ValueError(why)
    s=j('OEM-EXECUTION-STATUS.json');b=j('QEMU-BUILD-RECEIPTS.json')
    reps=[p/'QEMU-AUTHORED-REPLAY.json',p/'QEMU-FACTORIAL.json']
    need(b['authored_replay_sha256']==[sha(reps[0])]*2 and b['factorial_sha256']==sha(reps[1]),'receipt bytes changed')
    fac=j(reps[1].name);r=j(reps[0].name)
    need(set(fac['runs'])=={f'{i:03b}' for i in range(8)},'factorial incomplete')
    need(len({v['binary_sha256'] for v in fac['runs'].values()})==8,'distinct binaries missing')
    for k,v in fac['runs'].items():
        irq=v['timer']
        need(irq['late_unmask']==dict(irq=int(k[0]),intevt=0x400*int(k[0])) and irq['never_started']['irq']==0 and irq['armed_overflow']['irq']==1,k+': IRQ')
        need(set(v['attributes'])==({'False','True'} if k[1]=='1' else {'False'}),k+': PTEA cases')
        for direct,obs in v['attributes'].items():
            for field in ('captured_UTLB_hits','direct_ITLB_hits'):need(obs[field]==(16 if k[2]=='1' else 8),k+': array')
            need(obs['later_PTEA_read']==(list(range(15,-1,-1)) if direct=='True' else None),k+': PTEA')
    optical=r['ide_identify_no_media']
    need(optical['qemu-stock']==optical['qemu-ptea-arrays'] and len(optical['qemu-stock'])==6,'IDE controls')
    for v in ('first','second'):
        need(r['flatview'][v]['sampled_flatview_entries']['12000000'] is None,'unrecognized board representation')
    need(not r['native_boot_run'] and r['actual_oem_accesses']==0 and fac['oem_runs']==0,'scope changed')
    need(s['release']=='BLOCKER 001 / NO_GO' and s['status']=='BLOCKED_EXTERNAL' and s['native_sessions']==0 and s['handoff_to_provider'] is None and s['new_native_gates']==[],'OEM promotion requires independent evidence')
    for k in ('cold_boot_confirmed','system_processes_confirmed','system_threads_confirmed','filesys_w32a_confirmed','siemens_file_handle_confirmed','cdfs_confirmed','data_manager_confirmed','route_calculation_confirmed','atlas_confirmed'):
        need(s[k] is False,'unsubstantiated '+k)
    refs=j('SOURCE-REFERENCES.json')['sources']
    for c in j('OEM-COMPONENTS.json')['components']:
        need(bool(c['evidence']) and all(i in refs for i in c['evidence']),'unresolved component reference')
    if repository:
        for v in refs.values():
            if 'repo_path' in v:need(sha(Path(repository)/v['repo_path'])==v['sha256'],'pinned repository artifact changed: '+v['repo_path'])
    nodes=j('OEM-DEPENDENCIES.json')['nodes']; seen=set()
    for n in nodes:
        need(set(n['requires'])<=seen and n['key'] not in seen,'unresolved, repeated or cyclic dependency');seen.add(n['key'])
    return {'scope':'checked public lab receipts; not a live provider','status':s['status'],'release':s['release'],'native_gates':s['new_native_gates'],'factorial_states_verified':len(fac['runs']),'r2d_optical_controls_per_binary':len(optical['qemu-stock']),'hardware_external_dependencies':[n['key']for n in nodes if n['state']=='BLOCKED_EXTERNAL']}
if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--repo',type=Path);ap.add_argument('--dir',type=Path);a=ap.parse_args()
    try:print(json.dumps(verify_platform(a.dir,a.repo),indent=2,sort_keys=True))
    except (OSError,ValueError,KeyError,TypeError) as e:print(str(e),file=sys.stderr);sys.exit(2)
