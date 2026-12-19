#!/usr/bin/env python3
"""Check decisive S5 outliers through stock MP0 normalization and shape code."""
import argparse
import json
from pathlib import Path
import runpy
import struct

from s5_common import NAV_DATA, disc_member, layout, load_bound_file, need, sources
from s5_stock_distance import CORE_CODE, METRIC, NAV_CODE, VM_PIN

META, GEOM, ADDR = 0x14000000, 0x15000000, 0x16000000
NORM_CALLEES = ((0x104d3f8,0x104d40c),(0x104d6f0,0x104dbe4),
                (0xff87cc,0xff87d2),(0x1fcb2a4,0x1fcb436))
CONTROLS = {'BNL': ((3409,1),(3931,2),(0,115)),
            'SC': ((4745,4),(9324,2))}


def u(v):
    return struct.pack('<I',v)


def d(b,n):
    return struct.unpack_from('<I',b,n)[0]


def run(bnl,sc,reader,shape,modules,vm,root):
    helpers=sources(root,reader,shape)
    load_bound_file(vm,VM_PIN)
    m=runpy.run_path(str(vm))
    NODE,OUT,STACK=(m[k] for k in ('NODE','OUT','STACK'))
    nav=load_bound_file(modules/'NavigationRem.dll'/'section_0.bin',NAV_CODE)
    extra=((0x10d7000,load_bound_file(modules/'NavigationRem.dll'/'section_2.bin',NAV_DATA)),
           (0x1fa1000,load_bound_file(modules/'coredll.dll'/'section_0.bin',CORE_CODE)))

    class Lab(m['VM']):
        def read(self,address,size):
            for lo,blob in extra:
                if lo<=address<=lo+len(blob)-size:
                    return blob[address-lo:address-lo+size]
            return super().read(address,size)

    def leaf(data,lo,hi,abi,count,*,setup=None,budget=1500,extra=(),stop=None):
        v=Lab(nav)
        v.base=0xfd1000
        out,_=v.run(data,entry=lo,allowed=(lo,hi),abi=abi,output_size=count,
                    setup=setup,budget=budget,allowed_extra=extra,
                    **({} if stop is None else {'stop_at':stop}))
        return out,v

    result={}
    for key,iso in (('BNL',bnl),('SC',sc)):
        mp=disc_member(iso,key,helpers)
        rows=layout(mp,helpers)
        cases=[]
        for parcel,edge in CONTROLS[key]:
            loc,raw,n=rows[parcel]
            page=helpers[1](mp[loc:loc+n],raw)[1]
            _,_,_,length,host,_=list(helpers[-1](page,parcel,helpers[-2]))[edge]

            def norm_init(v):
                v.put(OUT,bytes(0x78))
                v.put(OUT+0x64,u(GEOM))
                v.put(OUT+0x6c,u(ADDR))
                v.put(GEOM,bytes(300000))
                v.put(ADDR,bytes(100000))
                v.put(STACK+0x10,u(0))

            meta,norm=leaf(page,0x104dbe8,0x104de88,dict(r4=OUT,r5=NODE,r6=NODE,r7=8),0x78,
                           setup=norm_init,extra=NORM_CALLEES,budget=18*len(page)+10000)
            need(norm.regs()['r0']==0,'actual stock normalization failed')
            at,count,extent=struct.unpack_from('<HHH',page,40)
            need(d(meta,0x60)==count and norm.read(d(meta,0x5c),extent)==page[at:at+extent],
                 'normalized S10 differs from stock source')
            sizes=(d(meta,0x20)*12,d(meta,0x28)*12,d(meta,0x30)*10,d(meta,0x38)*16,extent)
            buffers=tuple((d(meta,field),norm.read(d(meta,field),size))
                          for field,size in zip((0x1c,0x24,0x2c,0x34,0x5c),sizes) if size)

            def shape_init(v):
                for addr,blob in buffers:
                    v.put(addr,blob)
                v.put(META,meta)
                v.put(STACK+0x10,u(META))
                v.put(STACK+0x38,u(OUT))

            # Call the stock post-provider shape consumer with actual data from stock normalization.
            # This is not a live provider call: the caller carries buffers between separate runs.
            npoint=len(host)
            coords,consumer=leaf(b'',0x106066a,0x10607de,dict(r9=edge,r13=3,r8=npoint),npoint*12,
                                  setup=shape_init,stop=0x10607e0,budget=18000)
            actual=tuple(struct.unpack_from('<ii',coords,j) for j in range(0,len(coords),12))
            need(actual==host and consumer.regs()['r0']==npoint,'stock vertices differ from host decoder')
            lens=[]
            for j in range(0,len(coords)-12,12):
                _,v=leaf(coords[j:j+24],*METRIC[0],dict(r4=NODE,r5=NODE+12),0,extra=METRIC[1:])
                lens.append(v.regs()['r0'])
            cases.append(dict(parcel=parcel,edge=edge,vertices=npoint,all_xy_match_host=True,
                              stored_S5=length,sum_stock_chords=sum(lens),
                              norm_steps=norm.steps,shape_steps=consumer.steps))
        result[key]=cases
    return dict(scope='unchanged normalization, shape consumer and chord leaves with caller-transferred buffers',
                live_provider=False,OEM_writer_confirmed=False,controls=result)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for field in ('bnl','sc','reader','shape','modules','vm','root'):
        p.add_argument(field,type=Path)
    print(json.dumps(run(**vars(p.parse_args())),indent=2,sort_keys=True))
