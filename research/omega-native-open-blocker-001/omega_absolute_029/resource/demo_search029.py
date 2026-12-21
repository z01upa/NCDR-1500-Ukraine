"""Demonstrate a real homonym via both actual city-specific lookup roots (no road directions)."""
import argparse,collections,json
from pathlib import Path
from domains029 import pin,need,js
from read_domains029 import Index
def run(base,work):
    name='multiregion-windows-a.NON_DRIVABLE';d=work/name;field=work/'fields'/name;i=Index(base,d,pin(d/'EDITION.json'),field)
    names=collections.defaultdict(set)
    for rd,uk in i.labels.items():names[uk].add(i.roads[rd][0])
    title=next(n for n in sorted(names) if len(names[n])>1);rows=[]
    for c in sorted(names[title]):
        city=i.owners[c];res=i.find(city['name'],title);need(res and all(x['owner']==city['city_key'] for x in res),'foreign domain')
        for x in res:rows.append({'city':city['name'],'street':x['source_name'],'city_relation':city['settlement']['id'],'city_id':c,'wire':x['wire_name'],'RD':x['rd'],'physical_s5_count':len(x['S5']),'route_target':False})
    need(len({r['RD'] for r in rows})==len(rows),'cross-city conflation')
    return {'edition_sha256':pin(d/'EDITION.json'),'same_exact_Ukrainian_street':title,'separate_search_results':rows,'cross_owner_homonyms_total':sum(len(s)>1 for s in names.values()),'native':False}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('base',type=Path);p.add_argument('work',type=Path);a=p.parse_args();print(json.dumps(run(a.base,a.work),ensure_ascii=False,indent=2))
