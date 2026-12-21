"""Functional searches, cross-domain homonym checks, and independent S7 relocation equivalence."""
import argparse,collections,json
from pathlib import Path
from domains029 import need,pin,js
from read_domains029 import Index
def run(base,w,p):
    def get(l):
        d=w/(p+'-'+l+'.NON_DRIVABLE');f=w/'fields'/d.name
        return Index(base,d,pin(d/'EDITION.json'),f)
    a,b=get('a'),get('b');need(a.roads==b.roads and a.labels==b.labels,'different logical road dictionaries')
    found=0;ambiguous=0;duplicates=collections.defaultdict(set);neg=0;changed=0;parallel=0
    for i,(c,word) in a.roads.items():
        city=a.owners[c];u=a.labels[i];duplicates[u].add(c);ra={k:(x,y) for x,y,k in a.refs[i]};rb={k:(x,y) for x,y,k in b.refs[i]}
        need(ra.keys()==rb.keys(),'missing logical road occurrence');changed+=sum(v!=rb[k] for k,v in ra.items());parallel+=len(ra)
        for idx in (a,b):
            for owner,spell in [(city['name'],u),(city['name:en'],word)]:
                result=idx.find(owner,spell);need(any(r['rd']==i for r in result) and all(r['owner']==city['city_key'] and r['route_target'] is False for r in result),'false owner or unresolved exact term');ambiguous+=int(len(result)>1);found+=1
            need(not idx.find('__not_an_osm_owner__',u),'unqualified street owner leakage');neg+=1
    return {'profile':p,'physical_editions':[a.report,b.report],'logical_street_records':len(a.roads),'cross_owner_exact_Ukrainian_homonyms':sum(len(v)>1 for v in duplicates.values()),'valid_bilingual_queries':found,'ambiguous_bilingual_results_retained':ambiguous,'foreign_owner_negative_queries':neg,'physical_s7_per_edition':parallel,'physical_keys_changed_across_layouts':changed,'native':False,'S8':0}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('base',type=Path);p.add_argument('work',type=Path);p.add_argument('profile');a=p.parse_args();print(js(run(a.base,a.work,a.profile)))
