
"""Stock PDX row tail into regional distance/bearing input; unchanged local cuts."""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

from pdx_secondary_mf6 import BASE, ORIGINAL, TREE, need, original_categories

MASK=(1<<32)-1
NAV=0x11b1000
VM_SHA='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'
TEXT_SHA='26bc4d4cbc30118e1a5d671231ecd2b562f72f3b796ed5841b7d1ee3e5692d8d'


def readback(repo, modules, cases):
    sys.path.insert(0,str(repo/TREE/'omega_absolute_005'))
    from pdx_primary_mf5 import pin
    from importlib.util import spec_from_file_location,module_from_spec
    s=spec_from_file_location('mf006_tail_vm',pin(repo/TREE/'one_road/s4_field_291.py',VM_SHA))
    L=module_from_spec(s);s.loader.exec_module(L)
    q=L.VM(pin(modules/'NaviDB.dll/section_0.bin',TEXT_SHA).read_bytes());q.base=NAV
    stats=Counter()
    seq=sha256()
    for row,query in cases:
        # This is from an immutable original secondary row after the real read
        # which was not executed here; the native BE reads are unrestricted
        # math on that exact 20-byte value, no injected native result.
        tail=row.wire[-20:]
        words=unpack_from('>5I',tail)
        before=b'\x6d'*0xc8
        trace=[]
        def init(v):
            v.put(L.NODE+4,tail)
            v.put(L.OUT,before)
        view,_=q.run(b'',entry=0x11bc6ae,stop_at=0x11bc6f0,setup=init,
                     abi={'r14':L.NODE,'r8':L.OUT},allowed=(0x11bc6ae,0x11bc6ee),
                     allowed_extra=((0x11ba318,0x11ba33c),),budget=260,output_size=len(before),
                     watch=((L.NODE+4,L.NODE+24,'ORIGINAL_TRAILER'),(L.OUT,L.OUT+len(before),'DORMANT_RECORD')),
                     observer=trace.append)
        rd=[e['addr']-L.NODE for e in trace if e['kind']=='READ' and 'ORIGINAL_TRAILER' in e['provenance']]
        wr=[(e['addr']-L.OUT,e['size']) for e in trace if e['kind']=='WRITE' and 'DORMANT_RECORD' in e['provenance']]
        need(rd==list(range(4,24)) and wr==[(j,4) for j in range(0xa4,0xb8,4)],
             'five BE32 fields not observed in native row')
        need(view==before[:0xa4]+pack('<5I',*words)+before[0xb8:],
             'row tail projection or canary changed')
        need(tuple(v&MASK for v in (row.x,row.y))==words[:2],'coordinate decoding contract')
        stats['tail_reads']+=len(rd)
        stats['stock_five_word_projections']+=1
        stats['stock_integer_projection_steps']+=q.steps

        def prep_distance(v):
            v.put(L.NODE+4,view)
            v.put(L.ARGS,pack('<2i',*query))
        args=[]
        q.run(b'',entry=0x11bc06e,stop_at=0x11bcad0,setup=prep_distance,
              abi={'r8':L.ARGS,'r14':L.NODE,'r11':0},allowed=(0x11bc06e,0x11bc088),
              budget=100,output_size=0,
              watch=((L.NODE+4+0xa4,L.NODE+4+0xb8,'NATIVE_TAIL'),),observer=args.append)
        regs=q.regs()
        i4,i5,i6,i7=(regs[f'r{j}'] for j in range(4,8))
        need((i4,i5,i6,i7)==tuple(v&MASK for v in query+(row.x,row.y)),
             'regional control did not consume first two coordinates')
        need([e['addr']-L.NODE for e in args if e['kind']=='READ']==[0xa8,0xac],
             'unproven trailing fields entered distance call')
        argptrs=unpack_from('<2I',q.read(L.STACK+0x10,8))
        need(argptrs==(L.NODE+0xc0,L.NODE+0xc4),'unexpected regional distance/bearing output members')
        stats['stock_argument_projection_steps']+=q.steps
        q.run(b'',entry=0x11bcad0,stop_at=0x11bc8c4,abi={"r4":i4,"r5":i5,"r6":i6,"r7":i7},
              setup=lambda v:v.put(L.STACK+0x10,pack('<2I',*argptrs)),
              allowed=(0x11bcad0,0x11bcae8),budget=100,output_size=0)
        regs=q.regs()
        need((regs['r10'],regs['r9'])==((row.x-query[0])&MASK,(row.y-query[1])&MASK),
             'wrong signed delta before stock distance helper')
        stats['native_delta_steps']+=q.steps
        stats['native_delta_controls']+=1
        seq.update(tail)
    return dict(stats, private_input_wire_tails_sha256=seq.hexdigest())


def rank_edges(repo,modules):
    sys.path.insert(0,str(repo/TREE/'omega_absolute_005'))
    from pdx_primary_mf5 import pin
    from pdx_native_primary_mf5 import NativePDX
    n=NativePDX(repo,modules)
    q=n.v
    choices=[]
    # Scalars are deliberately simple synthetic comparison operands, not
    # synthetic successful routing or distance results in a live context.
    for incoming,existing in ((12,11),(11,11),(10,11),(0xffffffff,1),(1,0xffffffff)):
        def prep(v):
            v.put(n.nodes+0xbc,pack('<I',existing))
            v.put(n.args+0xbc,pack('<I',incoming))
        i,e=(x if x<2**31 else x-2**32 for x in (incoming,existing))
        passed=i>=e
        q.run(b'',entry=0x11bc128,stop_at=0x11bc136 if passed else 0x11bc116,
              abi={'r0':n.nodes,'r11':n.args},setup=prep,allowed=(0x11bc128,0x11bc134),
              output_size=0,budget=20)
        choices.append({'incoming':i,'existing':e,'advances_on_compare_ge':passed,'actual_steps':q.steps})
    return choices


def experiment(repo,modules,iso):
    sys.path.insert(0,str(repo/TREE/'omega_absolute_005'))
    from pdx_primary_mf5 import original_inputs
    result={}
    for i in ORIGINAL:
        data,_,pins=original_inputs(repo,i,iso/f'CD_{i}.iso')
        cases=[]
        for c in original_categories(data):
            if len(c.secondary)<3: continue
            location=c.grid.xmin,c.grid.ymin
            cases.extend((r,location) for r in (
                c.secondary[0][1][0], c.secondary[len(c.secondary)//2][1][0],
                c.secondary[-1][1][-1],c.secondary[0][1][-1]))
            if len(cases)>=12:
                break
        need(len(cases)==12,'not enough original secondary-row fixtures')
        result[i]={'input':pins, 'native_post_read':readback(repo,modules,cases)}
    return {'schema':'mf006-native-pdx-row-tail-v1','base_commit':BASE,'originals':result,
            'signed_rank_controls':rank_edges(repo,modules),'release':'NO_GO',
            'stock_trajectory_or_routing':False,'candidate_distance_evaluated':False,
            'real_native_read':False,'no_system_return_injected':True,
            'vm_sha256':VM_SHA,'navidb_section0_sha256':TEXT_SHA,
            'scope':'five BE32 words decoded, first two passed as XY to stock distance/bearing method, input delta verified; mathematical helpers and live queue not claimed'}


if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    for a in ('repo','modules','iso'):
        p.add_argument(a,type=Path)
    print(json.dumps(experiment(**vars(p.parse_args())),sort_keys=True,indent=2))

