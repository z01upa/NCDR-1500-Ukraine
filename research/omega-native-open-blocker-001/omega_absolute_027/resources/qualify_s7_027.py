"""Paired search + physical witnesses, including real mixed-edition and byte-flip negatives."""
import argparse,contextlib,collections,json,shutil,tempfile
from pathlib import Path
from civic_s7_027 import need,pin,js,sha
from civic_s7_read_027 import Search
def args(repo,civic,mp,s7):
    civic,mp,s7=map(Path,(civic,mp,s7))
    return [repo,civic,pin(civic/'MANIFEST.json'),mp,pin(mp/'BUILD.json'),s7,pin(s7/'S7-EDITION.json')]
def run(repo,ca,ma,sa,cb,mb,sb,cells):
    aa=args(repo,ca,ma,sa);bb=args(repo,cb,mb,sb)
    neg={}
    def reject(label,params):
        try:
            with contextlib.closing(Search(*params)):pass
        except ValueError as e:neg[label]=str(e)
        else:raise AssertionError(label+' accepted')
    reject('different S5 generation',aa[:3]+bb[3:5]+aa[5:])
    reject('different civic generation',aa[:1]+bb[1:3]+aa[3:])
    with tempfile.TemporaryDirectory() as t:
        bad=Path(t)/'bad';shutil.copytree(sa,bad);p=bad/'S7.fields';b=bytearray(p.read_bytes())
        if b:
            b[-1]^=1;p.write_bytes(b);reject('S7 body changed',aa[:5]+[bad,aa[-1]])
    with contextlib.closing(Search(*aa)) as a,contextlib.closing(Search(*bb)) as b:
        need(set(a.bykey)==set(b.bykey),'coverage differs between layouts')
        remap=0
        for k,x in a.bykey.items():
            y=b.bykey[k];need(x['rd']==y['rd'] and x['xy_e5']==y['xy_e5'],'source semantics differ')
            remap+=int((x['panel'],x['slot'])!=(y['panel'],y['slot']))
        nroads=aliases=confirmed=0;words=collections.defaultdict(set); owners=set()
        for (city,rd),histname in a.cat.reverse.items():
            town=a.cat.a.CITY_INFO[city][3]
            x=a.road(town,histname.decode());y=b.road(town,histname.decode())
            need(x['historic_rd']==y['historic_rd']==[rd] and x['claims']==y['claims'] and x['source_keys']==y['source_keys'],'CT/CL/RT/RL -> wrong S7')
            owners.update([rd] if x['physical'] else []);nroads+=1;words[histname].add(city)
        for city,alias,rd in a.cat.db.execute('select * from alias'):
            x=a.road(a.cat.a.CITY_INFO[city][2],alias);y=b.road(b.cat.a.CITY_INFO[city][2],alias)
            need(x['historic_rd']==y['historic_rd']==[rd] and x['source_keys']==y['source_keys'] and not x['route_target'],'Ukrainian alias, owner or target changed')
            aliases+=1;confirmed+=int(bool(x['physical']))
        examples={}
        for city,street in [('Харків','Космічна вулиця'),('Пісочин','Полтавське шосе')]:
            rr=a.road(city,street); examples[city+'/'+street]={'claims':rr['claims'],'rd':rr['historic_rd'],'physical_primary_s7_count':len(rr['source_keys']),'street_keys_sha256':sha((js(rr['source_keys'])+'\n').encode())}
        need(not a.road('невідомо','космічна вулиця')['claims'],'unknown municipality accepted')
        geo=a.match_cells(cells) if cells is not None else None
        return {'schema':'omega027-physical-search-acceptance/1','scope':'STRICT H26 iff geometry pin is H26, otherwise only exact owner matches on source-concordant ways; graphic lookup is street extent only',
                'civic_qualified_source':{'historic_rd_domains':nroads,'claim_keys_and_ambiguity':'O26 carry-forward, not new tests'},
                'lookup_to_new_physical_s7':{'rd_with_s7':len(owners),'unique_source_keys':len(a.bykey),'typed_primary_keys_moved_in_twin':remap,
                'duplicate_spellings_exercised_across_cities':sum(len(s)>1 for s in words.values()),'ukrainian_aliases_searched':aliases,'aliases_with_new_physical_s7':confirmed,'stopping_points':0},
                'regional_geometry_sha256':a.m['geometry_sha256'],'examples':examples,'editions':{'a':{'sha256':aa[-1],'manifest':a.m},'b':{'sha256':bb[-1],'manifest':b.m}},'independent_graphic_join':geo,'negative_controls':neg,'release':'BLOCKER 001 / NO_GO'}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for x in ('repo','civic_a','mp0_a','s7_a','civic_b','mp0_b','s7_b'):p.add_argument(x,type=Path)
    p.add_argument('--cells',type=Path);a=p.parse_args()
    print(json.dumps(run(a.repo,a.civic_a,a.mp0_a,a.s7_a,a.civic_b,a.mp0_b,a.s7_b,a.cells),ensure_ascii=False,indent=2,sort_keys=True))
