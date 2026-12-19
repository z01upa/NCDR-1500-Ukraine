#!/usr/bin/env python3
"""Genuine original CD_7187: four stock S5 -> u16 cost wrap witnesses, read-only."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import sys

VOL='9618e4f43a4954a69084075e26429bf5aa999b77c40b3c4ad1a0dd970683e2e7'
RESOURCE='9ab8777254e751521e408610c218b1c1085e5b9f71b289c0fdbaafc1c678cf2f'
EXPECT=((4122,157,41803,3296130,74912,9376),(16568,15,41803,3198706,72698,7162),
        (17031,0,37707,3296130,74912,9376),(17031,1,37707,3198706,72698,7162))

def need(ok,r):
    if not ok: raise ValueError(r)
def p32(i):return struct.pack('<I',i)
def u32(b,i=0):return struct.unpack_from('<I',b,i)[0]
def h(b):return sha256(b).hexdigest()

def run(iso,reader,shape,modules,vm,root,standard):
    sys.path.insert(0,str(standard))
    from s5_common import NAV_DATA, MEDIA, disc_member, layout, load_bound_file, sources
    from s5_stock_distance import CORE_CODE, NAV_CODE, VM_PIN
    from native_s5_consumers import MEM_NORM, DIV_LEAVES, NORM, GET, PACK, SPEED_INIT, TABLE, META, GEOM, ADDR
    helpers=sources(root,reader,shape)
    MEDIA['SP']=(VOL,'CD_7187','SPZ.MP0',RESOURCE)
    mp=disc_member(iso,'SP',helpers)
    rows=layout(mp,helpers)
    load_bound_file(vm,VM_PIN)
    m=runpy.run_path(str(vm))
    NODE,OUT,STACK=(m[k] for k in ('NODE','OUT','STACK'))
    nav=load_bound_file(modules/'NavigationRem.dll'/'section_0.bin',NAV_CODE)
    td=load_bound_file(modules/'NavigationRem.dll'/'section_2.bin',NAV_DATA)
    co=load_bound_file(modules/'coredll.dll'/'section_0.bin',CORE_CODE)
    class Lab(m['VM']):
        def read(self, address, size):
            for lo, blob in ((0x10d7000,td),(0x1fa1000,co)):
                if lo<=address<=lo+len(blob)-size: return blob[address-lo:address-lo+size]
            return super().read(address,size)
    def leaf(row,span,abi,n,*,extra=(),budget=1500,setup=None,stop=None,watch=()):
        v=Lab(nav);v.base=0xfd1000
        t=[]
        out,_=v.run(row,entry=span[0],allowed=span,abi=abi,output_size=n,allowed_extra=extra,budget=budget,
                    setup=setup,watch=watch,observer=t.append if watch else None,
                    **({} if stop is None else {'stop_at':stop}))
        return out,v,t
    _,tab,_=leaf(b'',SPEED_INIT,dict(r4=0),0,extra=DIV_LEAVES,budget=15000)
    table=tab.read(TABLE,128)
    d=struct.unpack_from('<I',table,4*9)[0]
    bias=struct.unpack_from('<I',table,64+4*9)[0]
    need((d,bias)==(44,22),'stock option 0 class-9 divisor and bias')
    res=[]
    for p,e,flags,L,q,low in EXPECT:
        loc,raw,n=rows[p]
        page=helpers[1](mp[loc:loc+n],raw)[1]
        off,num,end=struct.unpack_from('<HHH',page,20)
        need(end-off==14*num and e<num,'genuine compact S5 extent')
        wire=page[off+14*e:off+14*(e+1)]
        f,_,_,_,l=struct.unpack('<HIHHI',wire)
        need((f,l,(f>>3)&15)==(flags,L,9),'unexpected pinned original S5')
        need(((l+bias)//d,((l+bias)//d)&65535)==(q,low),'independent word narrowing oracle')
        def norm(v):
            v.put(OUT,bytes(0x78));v.put(OUT+0x64,p32(GEOM));v.put(OUT+0x6c,p32(ADDR))
            v.put(GEOM,bytes(300000));v.put(ADDR,bytes(100000));v.put(STACK+0x10,p32(0))
        meta,x,_=leaf(page,NORM,dict(r4=OUT,r5=NODE,r6=NODE,r7=8),0x78,setup=norm,extra=MEM_NORM,
                      budget=18*len(page)+10000)
        need(x.regs()['r0']==0,'stock normalization')
        buffers=tuple((u32(meta,at),x.read(u32(meta,at),u32(meta,at+4)*scale))
                      for at,scale in ((0x1c,12),(0x24,12),(0x2c,10),(0x34,16)) if u32(meta,at+4))
        def package(v):
            for a,b in buffers: v.put(a,b)
            v.put(META,meta);v.put(STACK+0x10,p32(META));v.put(TABLE,table)
            v.put(OUT,b'\xa5'*0x34+b'\x93'*8)
        record,y,t=leaf(b'',PACK,dict(r8=OUT,r10=p<<12|e),0x3c,setup=package,stop=0xffbac2,
                        extra=(GET,*DIV_LEAVES),watch=((OUT+8,OUT+16,'length_and_cost'),))
        need((u32(record,8),*struct.unpack_from('<HH',record,12))==(l,low,low)
             and record[0x34:]==b'\x93'*8,'full length and two native cost outputs')
        need(('0x00FFBA8A',l) in [(e['pc'],e['value']) for e in t],'length transfer not observed')
        res.append(dict(parcel=p,edge=e,stock_length=l,flags=f,wide_quotient=q,stock_cost_0x0c=low,
            stock_cost_0x0e=low,original_wire_sha256=h(wire),normalizer_steps=x.steps,packager_steps=y.steps))
    return dict(schema='omega_map_factory_001_s5_original_wrap_v1', original_iso_sha256=VOL,
       original_MP0_sha256=RESOURCE, actual_native_speed_table_sha256=h(table),
       initial_speed_mode=0, road_type_index=9, divisor=d,bias=bias,cases=res,
       live_route=False,live_provider=False, map_modified=False,
       meaning='original length survives; separately derived 16bit cost wraps; portable no-wrap gate is conservative policy, not an OEM format condition')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('iso','reader','shape','modules','vm','root','standard'):p.add_argument(arg,type=Path)
    print(json.dumps(run(**vars(p.parse_args())),indent=2,sort_keys=True))
