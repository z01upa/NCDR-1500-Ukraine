"""Rebuild named civil POI categories against an exact independently approved city."""
import argparse
from collections import Counter
from decimal import Decimal
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from xml.etree import ElementTree as ET

ROOT=Path(__file__).resolve().parents[3]
sys.path[:0]=[str(Path(__file__).resolve().parent),
              str(ROOT/'evidence/omega-convergence/pdx'),str(ROOT/'evidence/omega-genesis/pdx_reader'),str(ROOT)]
from bound import binding
from kharkiv_subset import ring_contains
from pdx_be_writer import emit, PROFILE
from pdx_inspect import inflate, inspect, FIELDS, CAT, INDEX, row, string

CATEGORIES={('amenity','fuel'):(5540,'LAB FUEL'),('amenity','parking'):(7520,'LAB PARKING'),
            ('amenity','hospital'):(8060,'LAB HOSPITAL'),('amenity','library'):(8231,'LAB LIBRARY'),
            ('tourism','museum'):(8410,'LAB MUSEUM')}
PITCH=127
UA_FALLBACK='AUDITED_UA_FALLBACK_LAB'


def civil_name(tags,ua):
    plain=next((tags[k] for k in ('name:en','name:uk','name') if k in tags
                and 0<len(tags[k])<=35 and all(32<=ord(c)<127 for c in tags[k])),None)
    if plain is not None:
        return plain,'prior_ascii_kept'
    if ua is None:
        return None,'not_enabled'
    try:
        return ua(tags),'existing_ua_fallback'
    except ValueError as exc:
        return None,str(exc)


def digest(data):
    return sha256(data).hexdigest()


def source_plan(osm,boundary,cty,*,osm_pin,boundary_pin,cty_pin,cty_candidate,
                city_claim,secondary_policy,profile,name_policy=None):
    if secondary_policy!='ALL_PRIMARY_LAB_CONTROL':
        raise ValueError('explicit lab secondary opt-in required')
    if (digest(osm),digest(boundary))!=(osm_pin,boundary_pin):
        raise ValueError('source revision')
    city_key,record_pin,city=city_claim
    doc=json.loads(boundary,parse_float=Decimal)
    if len(doc['features'])!=1 or doc['features'][0]['geometry']['type']!='Polygon':
        raise ValueError('polygon profile')
    outer,*holes=doc['features'][0]['geometry']['coordinates']
    if any(len(r)<4 or r[0]!=r[-1] for r in (outer,*holes)):
        raise ValueError('open ring')
    ua=None
    names=Counter()
    if name_policy is not None:
        if name_policy!=UA_FALLBACK:
            raise ValueError('unsupported name policy')
        sys.path[:0]=[str(ROOT/'research/omega-critical-hypothesis/pdx'),
                      str(ROOT/'research/omega-metropolis/overlay/evidence/omega-atlas/factory')]
        from poi_names_ua import choose as ua
    totals, groups, seen=Counter(),{},set()
    it=iter(ET.iterparse(BytesIO(osm),events=('start','end')))
    _,root=next(it)
    if root.tag!='osm':
        raise ValueError('expected source OSM XML')
    for event,e in it:
        if event!='end' or e.tag not in ('node','way','relation'):
            continue
        tag_rows=[(q.attrib['k'],q.attrib['v']) for q in e.findall('tag')]
        tags=dict(tag_rows)
        keys=set(tag_rows).intersection(CATEGORIES)
        if not keys:
            root.remove(e)
            continue
        totals['tagged_candidates']+=1
        if len(tags)!=len(tag_rows):
            reason='conflicting_duplicate_tags'
        elif e.tag!='node':
            reason='non_point_geometry'
        elif len(keys)!=1:
            reason='ambiguous_category'
        elif ('military' in tags or tags.get('landuse')=='military'
                or tags.get('access') in ('no','private','military')):
            reason='restricted_or_military'
        else:
            x,y=(Decimal(e.attrib[k]) for k in ('lon','lat'))
            outer_state=ring_contains(x,y,outer)
            hole_states=[ring_contains(x,y,r) for r in holes]
            if outer_state is None or None in hole_states:
                reason='on_boundary_not_inferred'
            elif not outer_state or any(hole_states):
                reason='outside_or_in_hole'
            elif (chosen:=civil_name(tags,ua))[0] is None:
                names[chosen[1]]+=1
                reason='unsupported_missing_or_long_name'
            else:
                name,codec=chosen
                names[codec]+=1
                oid=int(e.attrib['id'])
                if oid in seen:
                    raise ValueError('duplicate admitted source identity')
                seen.add(oid)
                kind,label=CATEGORIES[next(iter(keys))]
                g=groups.setdefault(kind,dict(id=kind,label=label,mode=2,grid_step=[PITCH,PITCH],points=[]))
                g['points'].append(dict(name=name,address='',house_raw=0,city_key=city_key,
                     city=city.decode('ascii'),phone='',x=round(x*100000),y=round(y*100000),opaque_tail=[0,0,0]))
                reason='admitted'
        totals[reason]+=1
        root.remove(e)
    categories=[groups[k] for k in sorted(groups)]
    points=[p for g in categories for p in g['points']]
    verified=binding(cty,cty_pin,cty_candidate,[SimpleNamespace(city_key=p['city_key'],city=city) for p in points],
                     [(city_key,record_pin,'exact')]*len(points),profile)
    xmin,ymin,xmax,ymax=min(p['x'] for p in points)-1,min(p['y'] for p in points)-1,max(p['x'] for p in points)+1,max(p['y'] for p in points)+1
    xmax+=(xmax-xmin)%PITCH==0
    ymax+=(ymax-ymin)%PITCH==0
    plan=dict(profile=PROFILE,dataset='CIVIL.LAB.PDX',format_32='LAB',format_64='LAB',
              bounds=[xmin,ymin,xmax,ymax],word56=0,categories=categories)
    proof=dict(verified,source_sha256=osm_pin,boundary_sha256=boundary_pin,counts=dict(totals),
               groups={g['id']:len(g['points']) for g in categories},secondary_policy=secondary_policy,
               secondary_rows=len(points),release='NO_GO',attribution='© OpenStreetMap contributors (ODbL)')
    if name_policy is not None:
        proof.update(name_policy=name_policy,name_counts=dict(names))
    return plan,proof


def verify_civil(raw,plan):
    logical,_=inflate(raw)
    proof=inspect(logical)
    h=FIELDS.unpack_from(logical,94)
    groups=plan['categories']
    if (proof['dataset']!='CIVIL.LAB.PDX' or h[6]!=len(groups)
            or list(h[:4])!=plan['bounds'] or h[14]!=0):
        raise ValueError('civil catalogue profile')
    start=h[7]
    for g in groups:
        label,start=string(logical,start,h[9])
        cat=CAT.unpack_from(logical,start)
        start+=CAT.size
        if (label!=g['label'].encode() or cat[0]!=g['id'] or cat[-1]!=g['mode']
                or cat[4:6]!=tuple(g['grid_step'])):
            raise ValueError('wrong civil category')
        primary,secondary=Counter(),Counter()
        for p in g['points']:
            value=(p['name'].encode(),p['address'].encode(),p['house_raw'],p['city_key'],
                   p['city'].encode(),p['phone'].encode(),p['x'],p['y'],*p['opaque_tail'])
            spatial=((p['x']-h[0])//cat[4])*cat[7]+(p['y']-h[1])//cat[5]
            primary[(p['city_key'],value)]+=1
            secondary[(spatial,value)]+=1
        for directory,base,relative,buckets,end,want in (
                (h[9],h[11],cat[3],cat[2],h[13],primary),
                (h[13],h[15],cat[9],cat[8],len(logical),secondary)):
            seen=Counter()
            for i in range(buckets):
                key,count,offset=INDEX.unpack_from(logical,directory+relative+12*i)
                pos=base+offset
                for _ in range(count):
                    p,pos=row(logical,pos,end)
                    vals=(p.name,p.address,p.number_candidate,p.city_key,p.city,p.phone,p.x,p.y,p.tail_a,p.tail_b,p.tail_c)
                    seen[(key,vals)]+=1
            if seen!=want:
                raise ValueError('civil row or spatial binding differs')
    if start!=h[9]:
        raise ValueError('civil catalogue extent')


def build_civil(osm,boundary,cty,*,osm_pin,boundary_pin,cty_pin,cty_candidate,
                city_claim,secondary_policy,profile='stock-shaped',raw=None,name_policy=None):
    plan,proof=source_plan(osm,boundary,cty,osm_pin=osm_pin,boundary_pin=boundary_pin,
                          cty_pin=cty_pin,cty_candidate=cty_candidate,city_claim=city_claim,
                          secondary_policy=secondary_policy,profile=profile,name_policy=name_policy)
    if raw is None:
        raw=emit(plan)
    verify_civil(raw,plan)
    return raw,dict(proof,bytes=len(raw),pdx_sha256=digest(raw))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('source','boundary','cty','reviewed_pins','output'):
        p.add_argument(k,type=Path)
    p.add_argument('--verify',action='store_true')
    p.add_argument('--ua-fallback-lab',action='store_true')
    a=p.parse_args()
    if not a.output.name.endswith('.NON_DRIVABLE.pdxlab'):
        p.error('output must have .NON_DRIVABLE.pdxlab suffix')
    pins=json.loads(a.reviewed_pins.read_bytes())
    city=(pins['cty_ordinal'],pins['cty_record_sha256'],pins['label'].encode('ascii'))
    raw,proof=build_civil(a.source.read_bytes(),a.boundary.read_bytes(),a.cty.read_bytes(),
                         osm_pin=pins['source_sha256'],boundary_pin=pins['boundary_sha256'],
                         cty_pin=pins['cty_sha256'],cty_candidate=pins['cty_sha256'],city_claim=city,
                         secondary_policy='ALL_PRIMARY_LAB_CONTROL',
                         raw=a.output.read_bytes() if a.verify else None,
                         name_policy=UA_FALLBACK if a.ua_fallback_lab else None)
    if not a.verify:
        with a.output.open('xb') as f:
            f.write(raw)
    print(json.dumps(proof,sort_keys=True))
