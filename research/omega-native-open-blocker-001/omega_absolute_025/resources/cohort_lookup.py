"""Pinned historical civic domains for H26 only. Never transfer their physical road IDs into a new edition."""
import argparse,hashlib,json
from contextlib import closing
from pathlib import Path
import address_index as a
H26='a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741'
COHORT='d022d85579c4c54e359c4ad74db09dbd56ceb8d4df3f052a99e0d7d853e11155'
def inputs(index,cohort):
    with Path(cohort).open('rb') as f:
        if hashlib.file_digest(f,'sha256').hexdigest()!=COHORT:raise ValueError('historical cohort bytes not pinned')
    m=a.verify(index,H26)
    if m['bbox_e7'] is not None:raise ValueError('full exact H26 catalogue required')
def lookup(index,cohort,city,street,house=None,limit=50):
    if not city.strip() or not street.strip() or type(limit) is not int or not 1<=limit<=500: raise ValueError('city, street, limit')
    inputs(index,cohort)
    with closing(a.ro(cohort)) as db:
        db.execute('ATTACH DATABASE ? AS new',(Path(index).resolve(strict=True).as_uri()+'?mode=ro',))
        cities={i for i,n in db.execute('SELECT city,display FROM city') if a.norm(n)==a.norm(city)}
        roads={i for i,c,n in db.execute('SELECT rd,city,source_display FROM road') if c in cities and a.norm(n)==a.norm(street)}
        roads.update(rd for c,n,rd in db.execute('SELECT city,name_key,rd FROM alias') if c in cities and a.norm(n)==a.norm(street))
        hits=[];total=0;keys=set()
        for rd in sorted(roads):
            for k,i,h,city_id in db.execute("""SELECT c.osm_kind,c.osm_id,e.house,c.geometric_city FROM claim c
               JOIN new.entries e ON e.category='address' AND e.kind=c.osm_kind AND e.id=c.osm_id AND e.version IS c.osm_version
               WHERE c.rd=? AND c.disposition='mapped' AND e.house=json_extract(c.source_tags_json,'$."addr:housenumber"') ORDER BY c.osm_kind,c.osm_id""",(rd,)):
                if house is not None and a.norm(h)!=a.norm(house):continue
                total+=1;keys.add((rd,city_id,h))
                if len(hits)<limit:hits.append({'source_id':f'{k}/{i}','literal_house':h,'historic_road':rd,'historic_city':city_id,'owner_basis':'OMEGA011_H26_POLYGON_AND_ROAD_DOMAIN','route_target':False})
        return {'schema':'omega025-historical-civic-search/1','source_sha256':H26,'cohort_sha256':COHORT,'historical_only':True,'total_claims':total,'distinct_keys':len(keys),'ambiguous':total>1,'truncated':total>limit,'items':hits,'route_targets':0}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('index','cohort','city','street'):p.add_argument(k)
    p.add_argument('--house');p.add_argument('--limit',type=int,default=50)
    print(a.canon(lookup(**vars(p.parse_args()))))
