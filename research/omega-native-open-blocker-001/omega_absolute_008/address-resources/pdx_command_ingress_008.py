"""Read authentic detached PDX DB slots through stock destination command ingress.

Stops on entry to the initial synchronization call; no lock or command executes.
Caller-owned CArray/storage carries native bytes, not a live destination/provider.
"""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack
import subprocess
import sys

from pdx_trailer_geometry_008 import BASE, PREV, fields, need, upstream


def checked_modules(repo):
    for name in ('pdx_native_metrics_mf7.py','pdx_native_db_vector_mf7.py'):
        p=PREV/name
        expected=subprocess.check_output(['git','-C',str(repo),'show',f'{BASE}:{p}'])
        need((repo/p).read_bytes()==expected,'changed prior executable control')
    sys.path.insert(0,str(repo/PREV))
    from pdx_native_db_vector_mf7 import LocalVector
    return LocalVector


class Probe:
    def __init__(self, repo, decoded, modules):
        self.old=checked_modules(repo)(repo,decoded,modules)

    def execute(self, row):
        old=self.old
        # Run the frozen real PDX projection, numeric LocationComposer
        # write, and CommonData serialization, in detached caller memory.
        frozen=old.run(row.wire,row)
        n=old.n
        m=n.m
        vector=n.vm.read(m.ARGS+0x2000,64)
        want=fields(row.wire)[2:]
        need(unpack('<3I',vector[32:44])==want and vector[:32]==b'\x6d'*32,
             'actual previous stock vector source differs')
        raw=self.consume(vector)
        need(raw['words']==want,'real stock three-input destination handoff differs')
        return raw|{'source_native_vector_sha256':sha256(vector).hexdigest(),
                    'source_stock_instructions':frozen['stock_representation_loop_steps']}

    def consume(self, vector):
        n=self.old.n
        m=n.m
        a=m.ARGS
        data=a+0x3000
        used=data+0x500
        body=data+0x700
        commands=0xff87b4
        watch=[]
        def setup(v):
            # Only bounded storage for the already serialized CArray. No
            # provider, active DB token, lock, object constructor or status.
            v.put(m.STACK+28,pack('<I',body))
            v.put(body+0x34,pack('<I',1))
            v.put(body+0x110,pack('<5I',0,used,14,14,0))
            v.put(used,vector)
        allowed=((0xfd18a8,0xfd18c0),(0x15a43ac,0x15a43ce),
                 (0x15a1090,0x15a10b6),(0x15a48a0,0x15a48ce))
        n.reset_observation()
        n.vm.run(b'',entry=0xfdec14,stop_at=commands,setup=setup,allowed=(0xfdec14,0xfdec44),
                 allowed_extra=allowed,budget=800,output_size=0,
                 watch=((used,used+len(vector),'caller-owned CommonData native vector'),),
                 observer=watch.append)
        regs=n.vm.regs()
        buffer=n.vm.read(regs['r15']+16,8)
        key,a1,a2=unpack('<3I',vector[32:44])
        need(buffer==pack('<2I',key,((a1&255)<<8)|(a2&255)),
             'actual native message-body packing differs')
        need([e['addr']-used for e in watch if e['kind']=='READ']==[32,36,40]
             and all(e['kind']!='WRITE' for e in watch) and n.vm.read(used,len(vector))==vector,
             'actual reads are not confined to graph slots 8,9,10')
        return {'words':(key,a1,a2),'command_body_sha256':sha256(buffer).hexdigest(),
                'native_steps':n.vm.steps,'read_indices':[8,9,10],'pre_lock_stop':'0x00ff87b4'}

    def negative(self,row):
        # Synthetic slot exchange and high-word-only variant retained as
        # adapter discriminators; not passed to a live system.
        key,q,side=fields(row.wire)[2:]
        need(q!=side and q<=7 and side<=3,'not a discriminating original row')
        raw=b'\x6d'*32
        tail=b'\x6d'*20
        intact=self.consume(raw+pack('<3I',key,q,side)+tail)
        swapped=self.consume(raw+pack('<3I',key,side,q)+tail)
        high_only=self.consume(raw+pack('<3I',key,q|0x11220000,side|0x33445500)+tail)
        need(intact['command_body_sha256']!=swapped['command_body_sha256'],
             'class/side exchange unexpectedly preserved command body')
        need(intact['command_body_sha256']==high_only['command_body_sha256'],
             'above-byte input changed output contrary to stock packer')
        return {'different_body_after_exchange':True,'same_body_with_unconsumed_high_bits':True,
                'independent_vector_mutations_not_an_address_or_a_route':True}


def run(repo, decoded, modules, original):
    m=upstream(repo)
    codes=('7184','7185','7186','7188')
    probe=Probe(repo,decoded,modules)
    result={}
    for entry in original:
        code,sep,where=entry.partition('=')
        need(sep and code in codes and code not in result,'unexpected original edition')
        _reader=m.frozen(repo,m.OLD/'pdx_primary_mf5.py')
        _directory=m.frozen(repo,m.PREV/'pdx_secondary_mf6.py')
        pdx,_,source=_reader.original_inputs(repo,code,Path(where))
        found={}
        try:
            for c in _directory.original_categories(pdx):
                for _,bucket in c.secondary:
                    for row in bucket:
                        _,_,_,q,s=fields(row.wire)
                        if 1<=q<=7 and 1<=s<=3:
                            found.setdefault((q,s),row)
                    if len(found)==21:break
                if len(found)==21:break
        finally:
            del pdx
        need(set(q for q,_ in found)==set(range(1,8)) and set(s for _,s in found)=={1,2,3},
             'original controls do not exercise the observed domains')
        values={}
        for (q,s),r in sorted(found.items()):
            a=probe.execute(r)
            _,_,_=a.pop('words')
            values[f'{q}.{s}']=a
        r=next(r for (q,s),r in sorted(found.items()) if q!=s)
        result[code]={'source':source,'native_pairs':values,'negative':probe.negative(r)}
    return {'schema':'omega-008-pdx-stock-command-ingress-v1','base_commit':BASE,
            'editions':result,
            'stock_source':'NaviDB real tail → stock detached CommonData vector → NavigationRem command-body packer',
            'address_or_poi_resolution_executed':False,'db_identity_gate_executed':False,
            'co_location_constructed':False,'caller_entry':'0x00fdec14',
            'packer_entry':'0x00fd18a8','synchronization_entry':'0x00ff87b4',
            'downstream_command_id_static_only':'0xaf','transport_or_destination_executed':False,
            'release':'NO_GO','runtime_rom_pins':probe.old.n.rom}


if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    for k in ('repo','decoded','modules'):
        p.add_argument('--'+k,type=Path,required=True)
    p.add_argument('--original',action='append',required=True)
    print(json.dumps(run(**vars(p.parse_args())),sort_keys=True,indent=2))

