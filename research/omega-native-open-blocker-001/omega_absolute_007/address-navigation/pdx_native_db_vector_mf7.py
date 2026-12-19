
"""Carry original PDX graph and XY fields into stock local 6-word DB vectors.

This executes no live GetLocation, CoLocation construction, SetDestination,
COM or provider. Only the actual serialization loop and reject-only identity
guard execute on caller-owned inactive storage.
"""
from argparse import ArgumentParser
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import pack,unpack_from

from pdx_native_metrics_mf7 import Native,inventory
from pdx_road_reference_mf7 import BASE,CODES,EdgeKey,OLD,PREV,frozen,load_one,s5helpers,need,tail_key


class LocalVector:
    def __init__(self,repo,decoded,modules):
        self.n=Native(repo,decoded,modules)
        mods,_=inventory(repo,decoded,modules)
        common=mods['commondata.dll']
        for s in common.sections:
            self.n.sections[common.linkbase+s.rva]=(common,s)
        refs={k:common.exports[common.symbols[k]]['link_va'] for k in (
                '?SetDBRepresentation@CoLocation@@QAAXJK@Z',
                '?GetDBRepresentation@CoLocation@@QBAKJ@Z',
                '?GetDBRepresentationSize@CoLocation@@QBAJXZ')}
        need(tuple(refs.values())==(0x15a4660,0x15a43ac,0x15a4360),'wrong real DB representation exports')
        self.actual_caller={'local_vector_origin':'0x00fef978','local_vector_stop':'0x00fefa1c',
                            'size_entry':'0x015a4360','get_entry':'0x015a43ac',
                            'write_entry':'0x015a4660','route_validator_entry':'0x00fd63b0'}

    def run(self,raw,oldrow,deny_control=False):
        projected,t=self.n.project_tail(raw)
        ref,xy,u=self.n.handoff(projected,'pick')
        q=self.n.vm;m=self.n.m
        where=m.ARGS
        body=m.ARGS+0x1000
        used=m.ARGS+0x2000
        wrap=m.ARGS+0x3000
        unavailable=m.ARGS+0x4000
        allowed=((0xff4a84,0xff4a88),(0xff4b18,0xff4bf4),
                 (0x15a1090,0x15a1116),(0x15a435e,0x15a43e8),
                 (0x15a4660,0x15a4696),(0x15a48a0,0x15a491c))
        guard=b'\x6d'*64
        def setup(v):
            v.put(where+0x78c,pack('<I',1))
            v.put(where+0x790,pack('<3I',*ref))
            v.put(where+0x7f0,pack('<3I',*xy))
            v.put(body+0x34,pack('<I',1))
            v.put(body+0x110,pack('<5I',0,used,14,14,0))
            v.put(used,guard)
            v.put(wrap+4,pack('<I',body))
            v.put(unavailable+0x4f4,pack('<I',0xffffffff))
        trace=[]
        self.n.reset_observation()
        q.run(b'',entry=0xfef978,stop_at=0xfefa1c,setup=setup,
              abi={'r11':where,'r12':0,'r14':wrap},
              allowed=(0xfef976,0xfefa1a),allowed_extra=allowed,output_size=0,budget=4000,
              watch=((used,used+len(guard),'inert representation vector'),),observer=trace.append)
        vector=q.read(used,len(guard))
        need(vector==guard[:32]+pack('<6I',*ref,*xy)+guard[56:],
             'native vector did not serialize six exact fields only')
        need([v['addr']-used for v in trace if v['kind']=='WRITE']==list(range(32,56,4)),
             'unexpected native vector element writes')
        route_steps=q.steps
        out={'original_secondary_row_fields_sha256':sha256(pack('<6I',*ref,*xy)).hexdigest(),
             'stock_projection_steps':t,'stock_lc_slot_steps':u,
             'stock_representation_loop_steps':route_steps,
             'guarded_indices':[8,9,10,11,12,13],
             'database_identity_written':False,'graph_reference_word_in_header':False}
        if deny_control:
            def setup_invalid(v):
                setup(v)
                v.put(used,vector)
            ev=[]
            # The explicit unavailable-identity control may not reach any
            # successful route validation or media operation.
            q.run(b'',entry=0xfd63b0,stop_at=0xfd6496,setup=setup_invalid,
                  abi={'r4':unavailable,'r5':wrap+4},allowed=(0xfd63b0,0xfd63f0),
                  allowed_extra=allowed,output_size=0,budget=1200,
                  watch=((used,used+len(vector),'actual local representation output'),),
                  observer=ev.append)
            need(q.regs()['r0']==0 and all(z['addr']==used and z['kind']=='READ' for z in ev)
                 and q.read(used,len(vector))==vector,'unavailable DB identity control unexpectedly proceeded')
            out['native_identity_rejection_no_destination']=True
            out['guard_steps']=q.steps
        return out


def experiment(repo,decoded,modules,media):
    NativeRunner=LocalVector(repo,decoded,modules)
    o=frozen(repo,OLD/'pdx_primary_mf5.py')
    prev=frozen(repo,PREV/'pdx_secondary_mf6.py')
    expected={}
    for i in CODES:
        data,_,source=o.original_inputs(repo,i,media/f'CD_{i}.iso')
        for c in prev.original_categories(data):
            if c.secondary:
                r=c.secondary[0][1][0]
                expected[i]=NativeRunner.run(r.wire,r,deny_control=i=='7184')|{'source':source}
                break
    # The historical CE exception remains rejected for authoring. The local
    # serialization stage alone does not check a physical parcel reference.
    cc,g,src=load_one(repo,media/'CD_7183.iso','7183',s5helpers(repo))
    held=None
    for c in cc:
        for _,seq in c.secondary:
            for r in seq:
                k=EdgeKey.from_word(tail_key(r.wire))
                if k.parcel==19489 and k.edge>=g.sub(k.parcel)[2]:
                    held=NativeRunner.run(r.wire,r,deny_control=True)|{'source':src}
                    break
            if held is not None:
                break
        if held is not None:
            break
    need(held is not None and len(expected)==8,'genuine native control coverage incomplete')
    return {'schema':'mf007-pdx-native-db-vector-v1','base_commit':BASE,
            'eight_original_stock_post_read_controls':expected,'invalid_ce_local_serialization':held,
            'provider_or_same_session_open':False,'full_colocation':False,'set_destination_executed':False,
            'route':False,'live_database_identity_supplied':False,'installed':False,
            'pins':NativeRunner.n.rom,'stock_entries':NativeRunner.actual_caller,
            'release':'NO_GO'}


if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    for x in ('repo','decoded','modules','media'):p.add_argument(x,type=Path)
    print(json.dumps(experiment(**vars(p.parse_args())),sort_keys=True,indent=2))

