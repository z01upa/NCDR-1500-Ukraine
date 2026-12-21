"""Assemble verified receipts from owner-disjoint parallel workers; fail on missing or conflicting profiles."""
import argparse,json
from pathlib import Path
import master_cli as m
import bench_regions as br
from search_demo import demo
def collect(work,city_queries):
    root=Path(work);d=json.loads((root/'checkpoint.json').read_bytes())
    for prof in br.PROFILES:
        pp=root/(prof+'.profile.json');p=json.loads(pp.read_bytes()) if pp.is_file() else d['profiles'].get(prof)
        if not p:raise ValueError('uncompleted profile: '+prof)
        old=d['profiles'].get(prof)
        if old and old!=p:raise ValueError('competing receipt for profile: '+prof)
        p=dict(p);A=root/(prof+'-A.FACTORY.NON_DRIVABLE');B=root/(prof+'-B.FACTORY.NON_DRIVABLE')
        cmp=m.diff(A,B)
        if cmp!=p['twin'] or p['deep_verification']['generation']!=cmp['left'] or not cmp['identical_generations'] or not p['deep_verification'].get('deep'):raise ValueError('invalid pair')
        # Directly verify stored receipt against both independent current generations.
        for sdir in (A,B):
            s=m.FactoryStore(sdir)
            with s.lock():g,man=s.generation();assert g==p['generation'] and man['objects']==p['outputs']
        p['search_demo']={city:demo(A,city) for city in city_queries[prof]}
        d['profiles'][prof]=p
    return d
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('work');a=p.parse_args()
    q={'pisochyn':['Пісочин'],'kharkiv':['Харків'],'dnipro':['Дніпро'],'kryvyi-rih':['Кривий Ріг'],'multiregion-windows':['Харків','Дніпро','Кривий Ріг','Пісочин']}
    print(json.dumps(collect(a.work,q),sort_keys=True,ensure_ascii=False,indent=2))
