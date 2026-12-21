"""Summarize fresh byte-complete search trees (including paired repeats and four-city negative controls)."""
import argparse,json
from pathlib import Path
from domains029 import need,pin
PROFILES=('kharkiv','pisochyn','dnipro','kryvyi-rih','multiregion-windows')
def load(p):return json.loads(p.read_bytes())
def put(p,v):p.write_text(json.dumps(v,ensure_ascii=False,indent=2,sort_keys=True)+'\n')
def collect(w,public):
    out={};rels={}
    for p in PROFILES:
        checked=load(w/(p+'.peer.json'));out[p]={'checks':checked,'editions':{}}
        for l in 'ab':
            name=f'{p}-{l}';path=w/(name+'.NON_DRIVABLE');again=w/'repeat'/path.name;fields=w/'fields'/path.name;secondfields=w/'repeat'/'fields'/path.name
            r,re=(load(v/(name+'.receipt.json')) for v in (w,w/'repeat'))
            expected={x.name for x in path.iterdir()};need(expected=={x.name for x in again.iterdir()} and all(pin(path/k)==pin(again/k) for k in expected),'different clean search bytes')
            fd={x.name for x in fields.iterdir()};need(fd=={x.name for x in secondfields.iterdir()} and all(pin(fields/k)==pin(secondfields/k) for k in fd),'different clean physical fields')
            need(r['verified']==re['verified'] and r['built']==re['built'] and r['companion']==re['companion'],'different clean readback')
            typ=w/'typ'/(name+'.NON_DRIVABLE.zip1');need(pin(typ)==pin(w/'repeat'/'typ'/typ.name),'different companion TYP')
            out[p]['editions'][l]={'build':r['built'],'verified':r['verified'],'companion':r['companion'],'files_sha256':{x:pin(path/x) for x in sorted(expected)},'files_counts_cleaned_twice':{'fields':len(fd),'search_and_trace':len(expected),'companion':1},'clean_builds_comparison':'ALL actual field, search and TYP files byte-identical','search_bytes':r['disk_bytes_search'],'timings_clean_pass_1':r['run'],'timings_clean_pass_2':re['run']}
            d=load(path/'EDITION.json')['domain'];rels.setdefault(p,[]).append({'layout':l,'domain_ids':[o['settlement']['id'] for o in d['owners']],'municipalities':[o['municipality']['id'] for o in d['owners']],'geo_sha256':d['geometry_sha256'],'fields_sha256':d['fields_sha256'],'held_ways_by_reason':d['hold_way_counts']})
    put(public/'REGIONAL-SEARCH-DOMAINS-029.json',{'scope':'Complete private author-domain CT/CL/RT/RL/RD/CTY; detached S7/S5/S0. Four settlement/municipality owners in merged profile; not continuous intercity coverage. No full dated MP0 nor route permissions here.','evidence':out,'source_attribution':'© OpenStreetMap contributors; ODbL 1.0; Geofabrik, 2026-12-19T21:20:56Z','all_native':False,'all_s8':0})
    put(public/'RESOURCE-DEPENDENCIES-029.json',{'six_search_resources':['CT','CL','RT','RL','RD','CTY'],'links':['source: dated settlement polygon + municipality polygon + explicit named highway + stable source way/node ID','CT -> CL -> RT -> scoped range in RL -> RD -> CTY owner','detached S7 -> O27 physical S5 -> S0 vertices','S7 -> matching RD bbox verified at both S5 ends','TYP suffix[0] -> RD type[0] and complete RL literal'],'profiles':rels,'unmet':{'PDX':['independent primary and secondary catalogue decision, target physical S5 and source-authorized selectors'],'IOF':['source-attested directed owner/target ordering and preserved head'],'IL':['same IOF edition, independent criteria for implicit and explicit targets'],'ZONE.CFG':['ordinary authored metadata defaults and clean device open'],'S8':['vehicle stop, position, side, physical encoding']},'native_edition_qualified':False})
if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('private',type=Path);a.add_argument('public',type=Path);v=a.parse_args();collect(v.private,v.public)
