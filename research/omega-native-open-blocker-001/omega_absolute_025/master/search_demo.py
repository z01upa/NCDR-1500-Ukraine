"""Independently check the city/street/house search interface on a sealed real projected generation.
Only aggregate counts/booleans plus the town name (not private addresses) are published.
"""
import argparse,contextlib,json
import master_cli as m
def demo(root,city):
    s=m.FactoryStore(root);a=m.lane('resources','address_index')
    with s.lock():
        gid,x=s.generation();path=s.object(x['objects']['addresses.sqlite']['sha256']);out={'generation':gid,'profile':x['config']['profile'],'city_query':city}
        with contextlib.closing(m.source.dbopen(path)) as c:
            z=a.search(path,city=city,category='settlement',limit=4);assert z['route_targets']==0
            out['exact_settlement_hits']=z['total'];out['actual_resolved_settlement']=z['total']>0
            for cat,where,flag in [('street',"street<>''",'actual_street_found'),('address',"street<>'' AND house<>''",'actual_street_and_number_found')]:
                r=c.execute("SELECT street,house,kind,id FROM entries WHERE category=? AND "+where+" ORDER BY kind,id LIMIT 1",(cat,)).fetchone()
                if not r:out[flag]=False;continue
                z=a.search(path,street=r[0],house=r[1] if cat=='address' else None,category=cat,limit=500)
                # A truncated result is not sufficient unless the selected typed claim actually appears.
                out[flag]=any(i['source_id']==f'{r[2]}/{r[3]}' and i['route_target'] is False for i in z['items'])
                out[cat+'_matching_claims']=z['total'];out[cat+'_route_targets']=z['route_targets']
                if not out[flag] or z['route_targets']!=0:raise ValueError('actual query missed own source identity')
            out['real_s8']=0;return out
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('store');p.add_argument('city');a=p.parse_args();print(json.dumps(demo(a.store,a.city),ensure_ascii=False,sort_keys=True))
