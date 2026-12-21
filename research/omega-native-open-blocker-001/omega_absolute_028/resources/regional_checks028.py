"""Independent edition-alternation controls; no publication of underlying city data."""
import argparse,json,struct,collections
from pathlib import Path
from lookup028 import StreetSearch
from search028 import js,hp,need
def check(repo,working,inputs):
    report={}
    for n in ('dnipro','kryvyi-rih'):
        a,b=[working/(n+'-'+l+'.NON_DRIVABLE') for l in ('a','b')]
        sa,sb=[StreetSearch(repo,w,hp(w/'EDITION.json'),inputs/(n+'-'+l+'.NON_DRIVABLE')) for l,w in [('a',a),('b',b)]]
        need(sa.display==sb.display and sa.by_id==sb.by_id,'changed logical dictionary')
        changed=0;total=0
        for i,term in sorted(sa.display.items()):
            def unpack(q):return [(x['author_rd'],x['source'],x['wire'],sorted(k for p,s,k in x['physical_s5'])) for x in q]
            aa=sa.find(sa.domain['name'],term);bb=sb.find(sb.domain['name:en'],sb.by_id[i].decode())
            need(aa and unpack(aa)==unpack(bb),'source/explicit alias selects not-equivalent logical way set')
            need(not sa.find('OTHER CITY',term),'cross-city leak')
            changed+=sum(k!=v for k,v in zip(sorted(aa[0]['physical_s5'],key=lambda v:v[2]),sorted(bb[0]['physical_s5'],key=lambda v:v[2]),strict=True));total+=len(aa[0]['physical_s5'])
        try:StreetSearch(repo,a,hp(a/'EDITION.json'),inputs/(n+'-b.NON_DRIVABLE'))
        except ValueError as e:wrong=str(e)
        else:raise ValueError('foreign panel edition accepted')
        report[n]={'city':sa.domain['name'],'city_relation':sa.domain['city_relation'],'municipality_relation':sa.domain['municipality_relation'],'exact_local_language_and_english_searches_checked':len(sa.display)*2,
             'negative_cross_city_searches':len(sa.display),'physical_rows':total,'different_physical_keys_across_layouts':changed,'foreign_panel_generation_refused':wrong,'oem':False,'real_s8':0}
    return report
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(n,type=Path) for n in ('repo','working','fields')];a=p.parse_args();print(js(check(a.repo,a.working,a.fields)))
