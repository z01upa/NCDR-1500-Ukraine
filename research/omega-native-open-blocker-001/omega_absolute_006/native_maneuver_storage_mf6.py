
"""Stock GetSingleManoeuvre struct projection, synthetic backing storage only.

All writer/getter instructions including CommonData array loops are genuine.
Stop before copy-out/final ACE object operations. No live route, allocator
return, maneuver processing, or voice playback is represented.
"""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

from pdx_secondary_mf6 import BASE,TREE,need

NS=0xfd1000; CS=0x15a1000
STOCK=(
    ('NavigationRem.dll',0,NS,'91d33ac02d82dc109e65d83c87e44a00cba02887fb14e6e5b136eb16db0a35a9'),
    ('NavigationRem.dll',2,0x10d7000,'f8c2a55f0897b13d03681c89619e9d83874d4c622ab776fccf43de476addcbe3'),
    ('CommonData.dll',0,CS,'a74e6c9c9c39b11e10bb51f15516726592f23f5d09a59a287bc4185c079e4ec7'),
    ('CommonData.dll',1,0x15a9000,'16c34809fe16074b0e6e76be1d45fa78fc17ab8f0fce97f8f3371f1a4ee76a1e'),
)
SIZES=[8,8,45]
CUT=(0xfe347c,0xfe3530)
STOP=0xfe358a
GROW=0x15a1e18
ALLOWED=((0x15a1090,0x15a1116),(0x15a1fc0,0x15a203c),(0x15a6f5c,0x15a7418))
FIELDS=(
    # API member, IAT literal/slot, getter, setter, field offset
    ('Angle',0xfe3544,0x10d7358,0x15a6f5c,0x15a713c,0x38),
    ('NextAngle',0xfe354c,0x10d7348,0x15a6f70,0x15a7160,0x3c),
    ('Indicator',0xfe3554,0x10d7328,0x15a6fa0,0x15a71ac,0x44),
    ('ToManeuver',0xfe3560,0x10d7344,0x15a6fb8,0x15a71d4,0x48),
    ('DirectionToProceed',0xfe3568,0x10d7340,0x15a6fd0,0x15a71fc,0x4c),
    ('DirectionToDestination',0xfe356c,0x10d733c,0x15a6fe8,0x15a7248,0x50),
    ('LeftSideRoads',0xfe3570,0x10d7350,0x15a7098,0x15a737c,0x60),
    ('RightSideRoads',0xfe3578,0x10d734c,0x15a70b8,0x15a73b0,0x74),
    ('OrientationBars',0xfe3580,0x10d732c,0x15a70d8,0x15a73e4,0x88),
)
RECORDS=(
    (0x35, 0x445, 36, 3, 0, 0x58),
    (0x87, 0x998, 1, 9, 0x8abd, 0x11),
    (0x00, 0xaa5, 1999, 2001, 0x5ef01234, 0xa8e3),
    (0x68, 0x667, 0x3c, 0x10, 0xffffffff, 0xfef5),
)


def reference(record):
    return (record[2]>>1, record[3]>>1, 0x10000000, record[4], 100000, 100000)


def run(repo, modules):
    sys.path.insert(0,str(repo/TREE/'omega_absolute_005'))
    from pdx_primary_mf5 import pin
    from pdx_native_primary_mf5 import VM_SHA
    from importlib.util import module_from_spec, spec_from_file_location
    helper=pin(repo/TREE/'one_road/s4_field_291.py',VM_SHA)
    s=spec_from_file_location('mf006_maneuver_vm',helper)
    L=module_from_spec(s);s.loader.exec_module(L)
    maps={}
    pins={'one_road/s4_field_291.py':VM_SHA}
    for name,idx,adr,h in STOCK:
        maps[adr]=pin(modules/name/f'section_{idx}.bin',h).read_bytes()
        pins[f'{name}:{idx}']=h

    def rd(a,n):
        for base,raw in maps.items():
            if base<=a<=base+len(raw)-n:
                return raw[a-base:a-base+n]
        raise KeyError(a)

    def dw(a):
        return unpack_from('<I',rd(a,4))[0]

    def exports():
        cb=0x15a0000
        h=rd(0x15ab120,40)
        _,_,_,_,_,base,nf,nn,fr,nr,orf=unpack_from('<IIHHIIIIIII',h)
        need(0<nn<=nf<4096,'unexpected export extent')
        table={}
        for i in range(nn):
            p=cb+dw(cb+nr+4*i)
            word=bytearray()
            for j in range(256):
                a=rd(p+j,1)
                if a==b'\0':
                    break
                word.extend(a)
            else:
                raise ValueError('unbounded export')
            ordinal=unpack_from('<H',rd(cb+orf+2*i,2))[0]
            need(ordinal<nf,'ordinal outside export table')
            table[word.decode('ascii')]=cb+dw(cb+fr+4*ordinal)
        return table

    exp=exports()
    binding=[]
    for name,lit,iat,get,put,offset in FIELDS:
        suffix='QAAXK@Z' if name=='Indicator' else ('QAAXJJ@Z' if offset>=0x60 else 'QAAXJ@Z')
        tail='QBAKXZ' if name=='Indicator' else ('QBAJJ@Z' if offset>=0x60 else 'QBAJXZ')
        need(dw(lit)==iat and dw(iat)==put and exp[f'?Set{name}@CoManeuver@@{suffix}']==put and
             exp[f'?Get{name}@CoManeuver@@{tail}']==get,'bound import/export signature differs')
        binding.append({'member':name,'setter':hex(put),'getter':hex(get),'idl_offset':offset})

    class V(L.VM):
        def read(self,a,n):
            try:
                return rd(a,n)
            except KeyError:
                return super().read(a,n)
    q=V(b'')
    parent=L.NODE+0x50
    raw=L.NODE+0x200
    where=L.NODE+0x600
    frame=L.ARGS+0x200
    wrapper=L.STACK+0x1c
    arrays=tuple((where+0x200+0x100*k) for k in range(3))
    idl=bytearray(b'\x65'*168)
    pack_idl=lambda field,value: idl.__setitem__(slice(field,field+4),pack('<I',value))
    pack_idl(0x34,1)     # valid finite backing-buffer ABI, not a live object
    for i,n in enumerate(SIZES):
        off=0x60+0x14*i
        for j,k in enumerate((0,arrays[i],n,n,0)):
            pack_idl(off+4*j,k)
    source=b''.join(pack('<6I',*r) for r in RECORDS)

    def prepare(v, left=SIZES[0]):
        area=bytearray(idl)
        area[0x68:0x6c]=pack('<I',left)
        v.put(where,area)
        v.put(parent+0x10,pack('<2I',len(RECORDS),raw))
        v.put(raw,source)
        v.put(frame,pack('<I',0))
        v.put(wrapper,pack('<I',where))
        for a,n in zip(arrays,SIZES,strict=True):
            v.put(a,b'\xa7'*(n*4+8))

    spans=((raw,raw+len(source),'reviewed scalar fixtures'),
           (where,where+len(idl),'IDL fixture'),
           (frame,frame+4,'validation result'))+tuple(
               (a,a+n*4+8,f'array{j}') for j,(a,n) in enumerate(zip(arrays,SIZES,strict=True)))

    outcomes=[]
    for ix,record in enumerate(RECORDS):
        trace=[]
        q.run(b'',entry=CUT[0],stop_at=STOP,allowed=CUT,allowed_extra=ALLOWED,
              abi={'r9':parent,'r10':ix,'r14':frame},setup=prepare,observer=trace.append,
              watch=spans,budget=16000,output_size=0)
        steps=q.steps
        observed=[(x['addr']-raw,x['size']) for x in trace
                  if x['kind']=='READ' and 'reviewed scalar fixtures' in x['provenance']]
        need(observed==[(ix*24+d,4) for d in (8,12,16)],'unexpected maneuver input reads')
        snapshot=q.read(where,len(idl))
        result=reference(record)
        expected=bytearray(idl)
        for fld,value in zip(FIELDS[:6],result,strict=True):
            expected[fld[-1]:fld[-1]+4]=pack('<I',value)
        need(snapshot==expected,'unexpected IDL stores')
        payload=[]
        array_steps=[]
        for j,(a,n) in enumerate(zip(arrays,SIZES,strict=True)):
            z=q.read(a,4*n+8)
            want=0xffffffff if j<2 else 0
            need(z==pack('<I',want)*n+b'\xa7'*8,'maneuver array values or guard bytes differ')
            payload.append(z[:4*n])
            array_steps.append(sum(x['kind']=='WRITE' and f'array{j}' in x['provenance'] for x in trace))
        need(array_steps==SIZES,'each stock array slot must be written exactly once')
        need(q.read(frame,4)==b'\0'*4,'stock validation result fixture changed unexpectedly')

        def setup_get(v):
            v.put(wrapper,pack('<I',where))
            v.put(where,snapshot)
            for a,b in zip(arrays,payload,strict=True):
                v.put(a,b)
        observed_get=[]
        for f,want in zip(FIELDS[:6],result,strict=True):
            q.run(b'',entry=f[3],abi={'r4':wrapper},setup=setup_get,allowed=ALLOWED[2],
                  allowed_extra=ALLOWED[:2],budget=300,output_size=0)
            got=q.regs()['r0']; need(got==want,'stock re-read differs')
            observed_get.append(got)
        readback=[]
        for j,(f,n) in enumerate(zip(FIELDS[6:],SIZES,strict=True)):
            for k in (0,n-1):
                q.run(b'',entry=f[3],abi={'r4':wrapper,'r5':k},setup=setup_get,allowed=ALLOWED[2],
                      allowed_extra=ALLOWED[:2],budget=300,output_size=0)
                got=q.regs()['r0']; need(got==(0xffffffff if j<2 else 0),'stock array endpoint differs')
                readback.append(got)
        outcomes.append({'fixture_index':ix,'stock_steps':steps,'observed_read_offsets':[a-ix*24 for a,s in observed],
                         'stock_scalar_values':observed_get,'stock_array_writes':array_steps,
                         'stock_first_last_array_readback':readback})

    negatives=[]
    for ix in (len(RECORDS),0xffffffff):
        trace=[]
        q.run(b'',entry=CUT[0],stop_at=STOP,allowed=CUT,
              abi={'r9':parent,'r10':ix,'r14':frame},setup=prepare,observer=trace.append,
              watch=spans,budget=100,output_size=0)
        need(not any('reviewed scalar fixtures' in x['provenance'] or 'IDL fixture' in x['provenance']
                     for x in trace),'out-of-bounds read or changes')
        reject=unpack_from('<I',q.read(frame,4))[0]
        need(reject==0x8207d0,'genuine stock bounds status differs')
        negatives.append({'index':ix,'guard_status':hex(reject),'read_row':False,'mutated_idl':False})

    q.run(b'',entry=CUT[0],stop_at=GROW,allowed=CUT,allowed_extra=ALLOWED,
          abi={'r9':parent,'r10':0,'r14':frame},setup=lambda v:prepare(v,7),
          budget=16000,output_size=0)
    regs=q.regs()
    need((regs['r4'],regs['r5'],regs['r6'])==(where+0x60,8,0xffffffff),
         'short backing array did not request actual resize')
    return {'schema':'mf006-native-maneuver-storage-v1','base_commit':BASE,'release':'NO_GO',
            'pins':pins,'input_word_count':6,'stock_invoked_fields':binding,'positives':outcomes,
            'negative_index':negatives,'short_array_stops_at_real_grow':hex(GROW),
            'request_count':regs['r5'],'resize_not_executed':True,
            'set_destination_executed':False,'stock_route_calculated':False,
            'real_maneuver_created':False,'system_response_substitution':False,
            'voice_playback':False,'numeric_units_inferred':False,
            'scope':'unchanged stock projection through connected getters/setters on explicit synthetic ABI buffers, no ready runtime'}


if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    p.add_argument('repo',type=Path)
    p.add_argument('modules',type=Path)
    print(json.dumps(run(*vars(p.parse_args()).values()),sort_keys=True,indent=2))

