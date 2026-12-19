"""Exercise the original Atlas graph-lane decision from exact FEA descriptors.

Each stock slice observes local explicit data inputs; no provisioned runtime,
provider data or installed database, and no patch/writer is performed here.
"""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from, iter_unpack
import sys

MF004_FEA = 'eecf41157a40f9e2d410ba57b5536fbf913c31feaa1f75dd2234fd52db9710f8'
BNL_FEA = 'dd2f2c4e33c8d74dfd16b759b6280076176e2b9b3e2c2535f30761850d75508b'
UK_FEA = 'c4bc7da2ac0ab3f1a4fda64b4a5876c4bdf5456bd607f152c1f42a0f6c47961e'
NAV_PHASE = 'ae95622aee552b2c8070793fbb492b90b5c733f61a28e4873a6c729ca5d9e66d'
EXPECTED_LEVELS = [0,0,0,0,1,1,1,2,2,3,3,3,3]
DESCRIPTORS,NAV_OUT = 0x17000000,0x10e0360

def need(v,msg):
    if not v:
        raise ValueError(msg)

def sha(b):
    return sha256(b).hexdigest()

def project_and_choose(bas,vm,blob):
    n,=unpack_from('>I',blob,88)
    need(n==4,'exact descriptor layout')
    desc=blob[100:100+76*n]
    check=pack('<'+'I'*(n*19), *(v for v, in iter_unpack('>I',desc)))
    vm.run(desc,entry=0x101313a,stop_at=0x10132fa,allowed=(0x1013138,0x10132f8),
           abi=dict(r4=0,r8=n,r9=0x10000000,r11=bas.OUT),output_size=len(desc),budget=4000)
    emitted=vm.read(bas.OUT,len(desc))
    need(emitted==check and vm.regs()['r0']==0,'native descriptor projection mismatch')
    host_values=[unpack_from('>I',desc,76*i+32)[0] for i in range(n)]
    by_profile=[]
    routed=skipped=0
    for profile in range(3):
        events=[]
        vm.run(b'',entry=0x100ac2c,allowed=(0x100ac2c,0x100ac98),
               abi=dict(r4=profile),budget=160,output_size=0,
               watch=((0x10d9a98,0x10d9a9c,'scale initializer'),
                      (0x10d9b18,0x10d9b1c,'scale initializer'),
                      (0x1137204,0x1137208,'scale initializer')),observer=events.append)
        regs={e['addr']:e['value'] for e in events if e['kind']=='WRITE'}
        need(set(regs)=={0x10d9a98,0x10d9b18,0x1137204},'stock initializer outputs differed')
        probes=[]
        for slot,want in enumerate(EXPECTED_LEVELS):
            def setup(w):
                for addr,val in regs.items(): w.put(addr,pack('<I',val))
                w.put(0x11371f8,pack('<I',n))
                w.put(0x1137200,pack('<I',DESCRIPTORS))
                w.put(DESCRIPTORS,emitted)
            writes=[]
            vm.run(b'',entry=0x1017018,stop_at=0x101705e,allowed=(0x1017018,0x101705c),
                   allowed_extra=((0x1016f80,0x1016fd8),(0x10178dc,0x10178f8),
                                  (0xff8910,0xff8914),(bas.CORE,0x1fe0fff)),
                   abi=dict(r5=slot,r6=NAV_OUT),setup=setup,budget=5500,output_size=0,
                   watch=((NAV_OUT,NAV_OUT+4,'real selector output'),),observer=writes.append)
            level=vm.regs()['r8']
            actual=vm.read(NAV_OUT,4)
            value=unpack_from('<I',actual)[0]
            need(level==want and value==host_values[want] and
                 [(e['pc'],e['addr'],e['size']) for e in writes if e['kind']=='WRITE']==
                 [('0x0101705C',NAV_OUT,4)],'stock descriptor +32 write/choice differs')
            picker_steps=vm.steps
            skip=(value==190)
            next_pc=0x104a700 if skip else 0x104a6d4
            # Supply precisely the output bytes produced by the previous stock
            # descriptor routine, not a successful service result.
            vm.run(b'',entry=0x104a6b0,stop_at=next_pc,allowed=(0x104a6b0,0x104a6d2),
                   allowed_extra=((0x104b778,0x104b77c),),output_size=0,budget=50,
                   setup=lambda w:w.put(NAV_OUT,actual))
            need(vm.regs()['r0']==value,'stock lane getter disagrees with actual descriptor')
            routed+=not skip
            skipped+=skip
            probes.append(dict(scale_slot=slot,level=level,selector_steps=picker_steps,
                 descriptor_32=value,actual_branch_target=hex(next_pc),lane_steps=vm.steps,
                 graph_lane_entered=False,graph_lane_would_be_considered=not skip))
        # Compact exact replay: keep every observed categorical result plus
        # both step counts, grouped by stock profile and scale-slot ordinal.
        by_profile.append(dict(profile=profile, descriptor_by_slot=[x['level'] for x in probes],
            plus32_by_slot=[x['descriptor_32'] for x in probes],
            actual_branch_targets_by_slot=[x['actual_branch_target'] for x in probes],
            selector_steps_by_slot=[x['selector_steps'] for x in probes],
            lane_steps_by_slot=[x['lane_steps'] for x in probes]))
    return dict(descriptor_flags32=host_values, native_descriptor_sha256=sha(emitted),
                mapping_count=39, graph_lane_eligible_count=routed, graph_lane_skipped_count=skipped,
                profiles=by_profile)

def run(repo,modules,bnl,uk,author):
    import pypcode
    need(pypcode.__version__=='3.3.3','wrong PyPcode runtime')
    stages=repo/'research/omega-native-open-blocker-001'
    sys.path[:0]=[str(stages/x) for x in ('map_factory_003','h14b_factory','h13_factory','h6_factory')]
    need(sha((stages/'map_factory_003/native_atlas_mf3.py').read_bytes())==NAV_PHASE,'wrong atlas baseline')
    import native_atlas_mf3 as bas
    from taxonomy import from_iso
    vm,_=bas.runtime(repo,modules)
    result={}
    for k,blob,expected in (('original_7184_BeNeLux',from_iso('7184',bnl),BNL_FEA),
                            ('original_7188_UK_Ireland',from_iso('7188',uk),UK_FEA),
                            ('detached_MF004_FEA',author.read_bytes(),MF004_FEA)):
        need(sha(blob)==expected,'wrong FEA input')
        header=bas.header_gate(vm,blob[:92])
        need(header['decision']=='BOTH_LOCAL_CHECKS_PASSED_NOT_ALLOCATED','stock local format gate did not pass')
        result[k]=dict(fea_sha256=expected,local_header_gate=header['decision'],**project_and_choose(bas,vm,blob))
    need(all((row['descriptor_flags32'],row['graph_lane_eligible_count'])==([0,190,190,190],12)
             for k,row in result.items() if k.startswith('original')),'original coarse control')
    a=result['detached_MF004_FEA']
    need(a['descriptor_flags32']==[0,0,0,0] and a['graph_lane_eligible_count']==39,'author coarse control')
    return dict(schema='mf004-fea-to-atlas-graph-lane-v1',release='NO_GO',
                scope='physical FEA inputs to genuine isolated post-read format/descriptor/scale and graph-lane controls',
                graph_callback_executed=False,live_data_manager=False,first_frame=False,
                modifications_to_stock=False,tests=result)

if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    for f in ('repo','modules','bnl','uk','author'):
        p.add_argument(f,type=Path)
    print(json.dumps(run(**vars(p.parse_args())),sort_keys=True,indent=2))
