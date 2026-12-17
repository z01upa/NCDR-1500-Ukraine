"""Revise evidence qualifiers without promoting any resource."""
import json,sys,hashlib
from pathlib import Path
PINS=(
'48a416c1877e91dedabaea2e21572b954372690098a328918d7c8209e82d0e40',
'fabbaeb0f35fab015d4872b8e548f4d44fe1fc13ce0cd9f66333b165b271c388',
'61aa98d166bfbd8f2af3417f381f679dfafefd8213e8414ec63b632979110ee0',
'a1bfcf3074541a44af57cc240f9b55ffd1af6a3da31449df9f0d14bbf051c672')
DEP={'MP0':['S8','IOF','IL'],'RD':['S8','MP0','RL','TYP','IOF'],'CT':['CTY','CL'],
     'CL':['CT','CTY','RT'],'RT':['CL','RL'],'RL':['RT','RD'],'CTY':['CT','CL','RD','PDX'],
     'IOF':['RD','S8','IL','MP0'],'IL':['RD','TYP','IOF','S8','MP0'],
     'FEA':['MP0','RD'],'PDX':['CTY'],'ZONE.CFG':['stock media registration']}
def update(files):
    if tuple(hashlib.sha256(x).hexdigest() for x in files)!=PINS:raise ValueError('unexpected revision')
    m,n,_,l=map(json.loads,files)
    total=sum(x['counts']['total'] for x in l)
    cap=sum(x['counts']['capped_exact'] for x in l)
    if (total,cap)!=(2667163,2667163) or n['structural_resource_types']!=8 or n['native_accepted'] or n['address_graph_link']:
        raise ValueError('inconsistent scope')
    if set(m['resources'])!=set(DEP) or (m['original_strict'],m['structural_dev'],m['native'])!=(3,8,0) or m['release']!='NO_GO':
        raise ValueError('unexpected resource promotion')
    m['verification_basis']={'legacy_receipt':PINS[2],'structural_receipt':PINS[1],'stock_IL_label_receipt':PINS[3]}
    for k,v in m['resources'].items():
        v['full_compile_verified']=False
        v['dependencies']=DEP[k]
    s=m['resources']['IL']
    s['verified_subfield']='All 2667163 explicit labels on three stock originals: target RD stem + optional spaced TYP suffix, capped at 45 bytes'
    s['remaining_blocker']='Explicit inclusion, implicit list expansion, city TYP binding and S8-to-road linkage are not verified.'
    return m
if __name__=='__main__':print(json.dumps(update([Path(p).read_bytes() for p in sys.argv[1:]]),indent=2))
