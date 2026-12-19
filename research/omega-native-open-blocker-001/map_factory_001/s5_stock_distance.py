#!/usr/bin/env python3
"""Use unchanged SH4 metric leaf on authentic coordinates and authored controls."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from math import cos, floor, radians
from pathlib import Path
import struct
import runpy
from s5_common import NAV_DATA, disc_member, layout, load_bound_file, native, need, parcel, sources, table_from_module

VM_PIN='9f78fc2ffa3fd2114b21f28fa65c35fa824f227546a0b7a310dc3cbd9f7621e8'
NAV_CODE='91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9'
CORE_CODE='9b40d4590d2157926ef78380c96da22e475a5ee916f6d1f255faa919f135c03f'
METRIC=((0x103b53c,0x103b6ba),(0x106b420,0x106b472),(0x10b3bcc,0x10b3bd2),
        (0x1fbd98c,0x1fbdcec),(0xff8910,0xff8916),(0x1fbf638,0x1fbf6d2))


def run(iso,reader,shape,modules,vm,root):
    helpers=sources(root,reader,shape)
    mp0=disc_member(iso,'BNL',helpers)
    t=table_from_module(modules)
    matches=sum(v==floor(29918*cos(radians(i*.65536))) for i,v in enumerate(t[:138]))
    need(matches==138,'unexpected Q13 lattice')
    load_bound_file(vm,VM_PIN)
    m=runpy.run_path(str(vm))
    VM=m['VM']; n=m['NODE']
    nav=load_bound_file(modules/'NavigationRem.dll'/'section_0.bin',NAV_CODE)
    extra=(
        (0x10d7000,load_bound_file(modules/'NavigationRem.dll'/'section_2.bin',NAV_DATA)),
        (0x1fa1000,load_bound_file(modules/'coredll.dll'/'section_0.bin',CORE_CODE)),
    )
    class Chord(VM):
        def read(self,a,size):
            for lo,data in extra:
                if lo<=a<=lo+len(data)-size:
                    return data[a-lo:a-lo+size]
            return super().read(a,size)
    rows=layout(mp0,helpers)
    truth=[];out=[];count=Counter()
    ctr=((0,115),(5,118),(5,259),(216,86),(1715,237),(1715,238),
         (5527,18),(5527,27),(5527,58),(5527,65),(5527,79))
    bounds=tuple(sorted(set({p for p,_ in ctr}) | set(range(15,len(rows),499))))
    def measure(a,b):
        mem=struct.pack('<iiIiiI',a[0],a[1],0,b[0],b[1],0)
        v=Chord(nav)
        v.base=0xfd1000
        v.run(mem,entry=METRIC[0][0],allowed=METRIC[0],abi=dict(r4=n,r5=n+12),output_size=0,
              allowed_extra=METRIC[1:],budget=1500)
        d=v.regs()['r0']
        need(d==native(a,b,t),'host vs unchanged SH4 chord discrepancy: '+str((d,native(a,b,t),a,b)))
        return d,v.steps
    for p in bounds:
        items=parcel(mp0,rows[p],p,helpers)
        picks={i for i,(idx,*_) in enumerate(items) if (p,idx) in ctr} | {0,len(items)//2,len(items)-1}
        for i in sorted(picks):
            idx,flags,_,word,line,_=items[i]
            measured=[measure(a,b) for a,b in zip(line,line[1:])]
            d,s=zip(*measured)
            count['real_edges']+=1
            count['chords']+=len(d)
            count['aggregate_SH4_instruction_steps']+=sum(s)
            count['edge_sum_equal_S5']+=sum(d)==word
            count['edge_sum_unequal_S5']+=sum(d)!=word
            if (p,idx) in ctr:
                out.append(dict(parcel=p,edge=idx,native_chords=d,s5_length=word,sum_native_chords=sum(d),
                                s5_minus_sum=word-sum(d),vertices=len(line),instruction_steps=sum(s)))
    seed=(435800,5200800)
    cases=[
      ('coincident',seed,seed),
      ('north',seed,(435800,5200900)),
      ('east',seed,(435900,5200800)),
      ('south_long',seed,(435800,5000799)),
      ('east_long_ratio',seed,(555800,5100800)),
      ('south_west',(-700000,-4200000),(-700100,-4200070)),
      ('equator_east',(0,0),(100,0)),
      ('high_north_east',(0,8999950),(10000,8999950)),
      ('nearest_north_negative',(-100,-100001),(-100,-100000)),
      ('chord_order_reversed',(555800,5100800),seed),
    ]
    for label,a,b in cases:
        value,steps=measure(a,b)
        truth.append(dict(label=label,distance=value,steps=steps))
    return dict(scope='isolated unchanged NavigationRem distance leaf; no process, OS, provider or OEM writes',
        table_sha256=sha256(struct.pack('<139h',*t)).hexdigest(),table_cosine_theoretical_interior_cells_matched=matches,
        synthetic_cases=truth,counts=dict(count),authentic_reference_cases=out,native_host_chord_match=True,
        confirmed_exact_OEM_writer=False,release='NO_GO')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('iso','reader','shape','modules','vm','root'):
        p.add_argument(k,type=Path)
    a=p.parse_args()
    print(json.dumps(run(**vars(a)),sort_keys=True,indent=2))
