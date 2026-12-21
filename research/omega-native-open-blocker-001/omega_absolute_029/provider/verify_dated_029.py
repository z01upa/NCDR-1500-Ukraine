"""CLI: independently join a lane-4 checked dated edition, then rebind it against lane-3's actual target bytes.
Only JSON aggregate statistics and digests belong in public results; outputs stay non-drivable.
"""
import argparse,hashlib,json,resource,struct,tempfile,time
from pathlib import Path
from dated_provider_029 import DatedCrossResourceSession,admit,hp,enc
from rebind_s7_029 import run as rebind
from cross_resource_session_029 import modules,need,at,term
def test(base,search_root,joined_root,work,profile,layout):
    t=time.monotonic();tag=f'{profile}-{layout}';search=search_root/(tag+'.NON_DRIVABLE');field=search_root/'fields'/(tag+'.NON_DRIVABLE');source=json.loads((search_root/(tag+'.receipt.json')).read_bytes());built=source['built'];typ=source['companion'];pin=built['manifest'];dst=work/('dated-'+tag+'.NON_DRIVABLE');joined=joined_root/(tag+'.NON_DRIVABLE.sqlite');jpin=json.loads((joined_root/(tag+'.json')).read_bytes())['file_sha256']
    ep=admit(base,search,field,pin,dst,search_root/'typ'/(tag+'.NON_DRIVABLE.zip1'),typ['typ_sha256']);v,_=modules(base)
    with v.baseline(base).Bundle(base,dst,ep) as b,DatedCrossResourceSession(base,v.Provider(b)) as s:
        cities=[term(at(s.files['CTY'],94+178*i+34,76)).decode() for i in range(s.count['CTY'])];h=hashlib.sha256();civic=0;edges=0
        for i in range(s.count['RD']):
            ci,word=struct.unpack('<I20x36s',at(s.files['RD'],94+60*i,60));txt=term(word).decode('ascii')
            hit=s.find(cities[ci],txt);need(hit['typ_empty_suffix_checked'] and hit['match']['rd']==i and not hit['full_mp0'],'physical lookup/type annotation failed');civic+=1;edges+=len(hit['edges'])
            h.update(enc([i,ci,txt,sorted([e['ends'],e['stored_length']] for e in hit['edges'])])+b'\n')
        need(civic==built['rd'] and edges==built['s7'],'physical search readback count mismatch')
    rebound=rebind(base,field,search,pin,joined,jpin,work/('rebound-'+tag+'.NON_DRIVABLE'))
    need(rebound['input_logical_labels']==edges,'initial S7 count differs from provider')
    return dict(profile=profile,layout=layout,pin=ep,externally_supplied_search_pin=pin,new_joined_field_pin=jpin,typed_s7=rebound,city_count=len(cities),eligible_physical_civic_queries=civic,returned_detached_s7_edges=edges,actual_search_to_s0_sha256=h.hexdigest(),typ_sha256=typ['typ_sha256'],pack_bytes=(dst/'DATA.PACK').stat().st_size,elapsed_seconds=round(time.monotonic()-t,3),process_peak_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,complete_dated_mp0=False,real_s8=0,native=False,release='BLOCKER 001 / NO_GO')
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('base','search_root','joined_root','private_work','profile','layout'):p.add_argument(n)
    a=p.parse_args();print(json.dumps(test(Path(a.base),Path(a.search_root),Path(a.joined_root),Path(a.private_work),a.profile,a.layout),indent=2,sort_keys=True))
