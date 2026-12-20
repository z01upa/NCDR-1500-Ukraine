"""Compare the exact OMEGA 011 geometric-city/street/literal-number cohort to another OSM extract.
Run locally; publish only counts, never raw claims, locations, labels or private source material.
"""
from collections import Counter
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import argparse,json,sqlite3
from address_topology_023 import canon
BASE='a1287adb3e052d19b1bcc6b9175062ede088e88b298b107693cd08125edec741'
PIN='57ddf8beebe73885a3224b3ca719ac29690eaaa23d698641178da38e45b5550c'
ADDRESS=('addr:housenumber','addr:street','addr:city','addr:place','addr:unit','addr:flats','addr:postcode')

def ro(path):
    return sqlite3.connect(Path(path).resolve(strict=True).as_uri()+'?mode=ro',uri=True)

def src(c):
    return json.loads(c.execute("SELECT value FROM manifest WHERE key='receipt'").fetchone()[0])

def identity(c,k,i):
    r=c.execute('SELECT version,lon_e7,lat_e7,tags FROM objects WHERE kind=? AND id=?',(k,i)).fetchone()
    if r is None: return None
    if k=='node': shape=(r[1],r[2])
    elif k=='way':
        shape=list(c.execute("""SELECT m.target_id,n.lon_e7,n.lat_e7 FROM refs m LEFT JOIN objects n ON n.kind='node'
         AND n.id=m.target_id WHERE m.owner_kind='way' AND m.owner_id=? AND m.target_kind='node' ORDER BY m.ordinal""",(i,)))
        if any(x[1] is None or x[2] is None for x in shape) or len(shape)<2:shape=None
    else:raise ValueError('O11 mapped cohort changed owner kind')
    return r[0],json.loads(r[3]),shape

def compare(claims,historical,current):
    counts=Counter(); key_counts=Counter(); h=sha256(b'['); prevkey=None; key_status=[]
    def flush():
        if not key_status:return
        key_counts['keys']+=1
        if len(key_status)>1:key_counts['duplicates']+=1
        if all(x=='all_source_fields_same' for x in key_status): key_counts['all_claims_same_own_fields_and_geometry']+=1
        if any(x=='absent' for x in key_status): key_counts['absent_claim_in_extract']+=1
        if any(x=='address_fields_differ' for x in key_status): key_counts['changed_address_field_in_cohort']+=1
    with closing(ro(claims)) as a,closing(ro(historical)) as b,closing(ro(current)) as c:
        historical_meta,current_meta=src(b),src(c)
        if historical_meta['source_sha256']!=BASE:raise ValueError('wrong historical source')
        for city,rd,num,k,i,v,claim_tags in a.execute("""SELECT geometric_city,rd,number_key,osm_kind,osm_id,osm_version,source_tags_json
          FROM claim WHERE disposition='mapped' ORDER BY geometric_city,rd,number_key,osm_kind,osm_id,osm_version"""):
            if counts['claims']:h.update(b',')
            h.update(json.dumps([city,rd,num,k,i,v],ensure_ascii=True,separators=(',',':')).encode('ascii'))
            if prevkey!=(city,rd,num):
                flush();key_status=[];prevkey=(city,rd,num)
            counts['claims']+=1
            old=identity(b,k,i)
            if not old or old[0]!=v or {key:old[1][key] for key in ADDRESS if key in old[1]}!=json.loads(claim_tags):
                raise ValueError('historical candidate not identical to exact H26 source')
            new=identity(c,k,i)
            if not new:
                counts['absent']+=1;key_status.append('absent');continue
            counts['present']+=1
            d={key for key in ADDRESS if new[1].get(key)!=old[1].get(key)}
            if d:counts['changed_address_fields']+=1
            if old[0]!=new[0]:counts['changed_object_version']+=1
            geo=old[2] is not None and new[2] is not None and old[2]==new[2]
            if not geo:counts['changed_or_incomplete_geometry']+=1
            if old[1]!=new[1]:counts['changed_any_tag']+=1
            unchanged=geo and old[1]==new[1] and old[0]==new[0]
            if unchanged:counts['all_source_fields_same']+=1
            key_status.append('all_source_fields_same' if unchanged else 'address_fields_differ' if d else 'other_difference')
        flush();h.update(b']')
    if h.hexdigest()!=PIN or counts['claims']!=11251 or key_counts['keys']!=7504:raise ValueError('incorrect exact 011 mapped cohort')
    return dict(schema='omega023-historical-address-key-repeat-v1',historical_source_sha256=BASE,current_source_sha256=current_meta['source_sha256'],
       mapped_cohort_sha256=PIN,keys=dict(key_counts),claims=dict(counts),real_s8_written=0,
       limits=['absence from extract does not prove deletion','same own tags, version and exact ordered node coordinates do not prove stable street/admin owner, driveway or vehicle rights','duplicates kept; exact historic search domain not reassigned to new roads'])
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('address_db');p.add_argument('h26_index');p.add_argument('new_index');a=p.parse_args()
    print(canon(compare(a.address_db,a.h26_index,a.new_index)))
