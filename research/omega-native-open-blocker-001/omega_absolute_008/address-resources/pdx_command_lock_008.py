"""Continue one authentic PDX-derived request into the first genuine CE lock.

A cold failure observation only. No API hook, thread identity, live claim or
successful continuation is supplied.
"""
from argparse import ArgumentParser
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack

from pdx_command_ingress_008 import Probe
from pdx_trailer_geometry_008 import BASE, upstream, fields, need


def run(repo,decoded,modules,original):
    old=upstream(repo)
    p=Probe(repo,decoded,modules)
    pdx,_,pins=old.frozen(repo,old.OLD/'pdx_primary_mf5.py').original_inputs(repo,'7184',original)
    categories=old.frozen(repo,old.PREV/'pdx_secondary_mf6.py').original_categories(pdx)
    r=next(row for _,rr in next(c for c in categories if c.secondary).secondary for row in rr)
    p.execute(r)
    native=p.old.n
    m=native.m
    q=native.vm
    source=fields(r.wire)[2:]
    words=q.regs()
    body=q.read(words['r15']+16,8)
    key, a, b=source
    need(body==pack('<2I',key,((a&255)<<8)|(b&255)), 'unexpected authentic pre-lock output')
    from pdx_native_metrics_mf7 import inventory
    mods,_=inventory(repo,decoded,modules)
    nav=mods['navigationrem.dll']
    core=mods['coredll.dll']
    [slot]=unpack('<I',nav.read(0x10d7014-nav.linkbase,4))
    need((slot,core.symbols.get('EnterCriticalSection'),
          core.exports[4]['link_va'])==(0x1fa99f8,4,0x1fa99f8),
          'genuine critical-section linkage differs')
    native.reset_observation()
    trace=[]
    try:
        q.run(b'', entry=0xff87b4, allowed=(0xff87b4,0xff87ba),
              allowed_extra=((0x1fa99f8,0x1fa9a40),),
              abi={'r4':words['r4']}, output_size=0, budget=80, observer=trace.append,
              watch=((0xff87b4,0xff87be,'actual synchronization thunk'),
                     (0x1fa99f8,0x1fa9a10,'actual COREDLL entry')),
              )
    except ValueError as ex:
        failure=str(ex)
    else:
        raise ValueError('unexpected successful cold lock')
    need(failure=='unmapped operand 00005808/4 at 01fa9a04',
         'unexpected first genuine lock dependency: '+failure)
    return {'schema':'omega-008-pdx-native-cold-command-lock-v1','base_commit':BASE,
            'original':pins,'native_pre_lock_body_sha256':sha256(body).hexdigest(),
            'sync_thunk':'0x00ff87b4','stock_iat_slot':'0x010d7014',
            'actual_core_export_name':'EnterCriticalSection','actual_core_export_ordinal':4,
            'actual_core_export_entry':'0x01fa99f8','first_unavailable_address':'0x00005808',
            'first_unavailable_access_bytes':4,'actual_pc':'0x01fa9a04',
            'observed':failure,'instructions_executed_to_boundary':q.steps,
            'no_return_injected':True,'live_destination_or_route':False,'release':'NO_GO'}


if __name__=='__main__':
    p=ArgumentParser(description=__doc__)
    for k in ('repo','decoded','modules','original'):
        p.add_argument('--'+k,type=Path,required=True)
    print(json.dumps(run(**vars(p.parse_args())),sort_keys=True,indent=2))

