"""OSM food-service source profile, not an NCDR resource. Requires osmium, shapely."""
import json, struct, sys
from pathlib import Path
from hashlib import sha256
from collections import Counter
import osmium
from shapely.geometry import shape, Point
from shapely.prepared import prep

def digest(b):
    return sha256(b).hexdigest()

def canonical(obj):
    return (json.dumps(obj,sort_keys=True,ensure_ascii=False,separators=(',',':'))+'\n').encode()

def inputs(root):
    p=root/'source/kharkiv-envelope.osm.pbf'
    g=root/'source/boundary.geojson'
    d=root/'confluence/Boundary.CONFLUENCE_LAB_ONLY'
    m=d/'Region.confluence.NON_DRIVABLE_FIXTURE.mp0lab'
    r=d/'CONFLUENCE_LAB_REVISION.json'
    pins=dict(pbf=digest(p.read_bytes()),polygon=digest(g.read_bytes()),
              mp0=digest(m.read_bytes()),receipt=digest(r.read_bytes()))
    if pins!=dict(pbf='5783bceb097ac1f7a6f1befba494988851d414cde6da836cda5aef93db392766',
                  polygon='10125bd52bf074965229170f1cd999a1987aa02410cd3855bc1a43bf9887e2b8',
                  mp0='06662bc79627bccfbe8d4d844ea69f7d461d014b2dbff00d443fa1b415c97cc1',
                  receipt='782a76306b69be6e7553af6a4fe1e317e318b391be2fef2776eb5b35e34cd707'):
        raise ValueError('wrong source or city revision')
    geom=json.loads(g.read_bytes())['features'][0]['geometry']
    return p,geom,struct.unpack_from('<4i',m.read_bytes(),94),pins

def build(root):
    p,g,(w,s,e,n),pins=inputs(root)
    area=prep(shape(g))
    rows=[]
    exclusions=Counter()
    for node in osmium.FileProcessor(str(p),osmium.osm.NODE):
        t=node.tags
        a=t.get('amenity')
        b=t.get('shop')
        if a not in ('restaurant','cafe') and b!='bakery':
            continue
        x,y=node.location.x,node.location.y
        if not area.contains(Point(x/1e7,y/1e7)):
            exclusions['outside_polygon_or_boundary']+=1
        elif not (100*w<x<100*e and 100*s<y<100*n):
            exclusions['outside_mp0_or_boundary']+=1
        elif t.get('access') not in (None,'yes','customers') or 'military' in t or (a and b):
            exclusions['ambiguous_or_restricted']+=1
        elif not (t.get('name') or t.get('name:uk')):
            exclusions['no_local_name']+=1
        else:
            rows.append(dict(id=node.id,version=node.version,lon_e7=x,lat_e7=y,
                             kind=a or b,name=t.get('name'),uk=t.get('name:uk'),en=t.get('name:en')))
    rows.sort(key=lambda r:r['id'])
    return dict(attribution='© OpenStreetMap contributors, ODbL https://www.openstreetmap.org/copyright',
                status='SOURCE_ONLY_NO_GO',pins=pins,rows=rows,excluded=exclusions)

def verify(root,raw):
    p,g,box,pins=inputs(root)
    obj=json.loads(raw)
    if raw!=canonical(obj) or pins!=obj['pins'] or obj['status']!='SOURCE_ONLY_NO_GO':
        raise ValueError('profile envelope')
    rings=[[(round(x*1e7),round(y*1e7)) for x,y in ring] for ring in g['coordinates']]
    def interior(x,y):
        parity=False
        for ring in rings:
            for (a,b),(c,d) in zip(ring,ring[1:]):
                if min(b,d)<=y<=max(b,d):
                    v=(c-a)*(y-b)-(x-a)*(d-b)
                    if v==0 and min(a,c)<=x<=max(a,c):
                        return False
                    if (b>y)!=(d>y) and (v>0)==(d>b):
                        parity=not parity
        return parity
    expected={}
    class Audit(osmium.SimpleHandler):
        def node(self,node):
            t=node.tags
            if t.get('shop')!='bakery' and t.get('amenity') not in {'cafe','restaurant'}:
                return
            t=dict(t)
            if 'military' in t or t.get('access','yes') not in ('customers','yes'):
                return
            if t.get('shop') and t.get('amenity') or not (t.get('name:uk') or t.get('name')):
                return
            x,y=node.location.x,node.location.y
            if box[0]*100<x<box[2]*100 and box[1]*100<y<box[3]*100 and interior(x,y):
                expected[node.id]=dict(id=node.id,version=node.version,kind=t.get('shop') or t.get('amenity'),
                    lon_e7=x,lat_e7=y,name=t.get('name'),uk=t.get('name:uk'),en=t.get('name:en'))
    Audit().apply_file(str(p))
    if not expected or canonical(obj['rows'])!=canonical([expected[k] for k in sorted(expected)]):
        raise ValueError('source mismatch')
    names=Counter(r['en'].strip().upper() for r in expected.values()
                  if r['en'] and r['en'].isascii() and r['en'].isprintable() and r['en'].strip())
    return dict(pins=pins,status=obj['status'],rows=len(expected),classes=Counter(r['kind'] for r in expected.values()),
                explicit_printable_ascii_en=sum(names.values()),unique_ascii_en_rows=sum(k==1 for k in names.values()),
                duplicate_ascii_en_rows=sum(k for k in names.values() if k>1),excluded=obj['excluded'],
                profile_sha256=digest(raw),native_pdx=False,cid=False,activated=False)

if __name__=='__main__':
    mode,root,file=sys.argv[1:]
    root,file=Path(root),Path(file)
    if mode=='build':
        raw=canonical(build(root))
        report=verify(root,raw)
        with file.open('xb') as f:
            f.write(raw)
    elif mode=='verify':
        raw=file.read_bytes()
        report=verify(root,raw)
        if canonical(build(root))!=raw:
            raise ValueError('rebuild mismatch')
    else:
        raise ValueError('build|verify ROOT PROFILE')
    print(json.dumps(report,sort_keys=True,indent=2))
