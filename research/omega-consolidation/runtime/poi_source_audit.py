"""Read-only census of tagged civilian nodes inside the pinned city boundary.
Counts source candidates only, not authoritative coverage or device compatibility.
"""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from xml.etree.ElementTree import iterparse
import json,sys
src,polygon=map(Path,sys.argv[1:])
pins=[sha256(p.read_bytes()).hexdigest() for p in (src,polygon)]
if pins!=['b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52','10125bd52bf074965229170f1cd999a1987aa02410cd3855bc1a43bf9887e2b8']:
    raise ValueError('unexpected source')
f,=json.loads(polygon.read_bytes())['features']
g=f['geometry']
if g['type']!='Polygon':raise ValueError('polygon required')
rings=[list(zip(r,r[1:])) for r in g['coordinates']]
def ring(x,y,edges):
    inside=False
    for (a,b),(c,d) in edges:
        if (b>y)!=(d>y) and x<(c-a)*(y-b)/(d-b)+a:inside=not inside
    return inside
kinds={'amenity','shop','tourism','leisure','healthcare'}
it=iterparse(src,events=('start','end'))
_,root=next(it)
depth=0
objects=Counter();stats=Counter();types=Counter()
for event,e in it:
    if event=='start':depth+=1;continue
    if depth==1 and e.tag in ('node','way','relation'):
        tags={t.attrib['k']:t.attrib['v'] for t in e if t.tag=='tag'}
        classes=kinds & set(tags)
        if classes:
            objects[e.tag]+=1
            if e.tag=='node':
                x,y=map(float,(e.attrib['lon'],e.attrib['lat']))
                if ring(x,y,rings[0]) and not any(ring(x,y,r) for r in rings[1:]):
                    types.update(classes)
                    stats['inside']+=1
                    if tags.get('name:uk') or tags.get('name'):
                        stats['named']+=1
                    if tags.get('name:en') and tags['name:en'].isascii():
                        stats['source_ascii_name_en']+=1
                    if tags.get('addr:street') and tags.get('addr:housenumber'):
                        stats['street_and_house']+=1
                    if tags.get('addr:city'):
                        stats['explicit_addr_city']+=1
        root.remove(e)
    depth-=1
print(json.dumps({'objects_by_geometry_in_extract':objects,'city_tag_keys_nonexclusive':types,'inside_city_node_stats':stats,'inputs':pins,'scope':'tag-key census; no category or native field inference; tagged ways and relations not spatially classified'},sort_keys=True,indent=2))
