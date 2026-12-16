from pathlib import Path
import xml.etree.ElementTree as ET
import json,hashlib
root=ET.parse('boundary.osm')
r=root.find("relation[@id='3154746']")
assert r is not None and {t.get('k'):t.get('v') for t in r.findall('tag')}['name']=='Харків'
ns={n.get('id'):(float(n.get('lon')),float(n.get('lat'))) for n in root.findall('node')}
ws={w.get('id'):[n.get('ref') for n in w.findall('nd')] for w in root.findall('way')}
parts=[ws[m.get('ref')] for m in r.findall('member') if m.get('type')=='way' and m.get('role')=='outer']
assert len(parts)==len(r.findall("member[@type='way']"))
ring=parts.pop(0)
while parts:
 matches=[(i,p if p[0]==ring[-1] else p[::-1]) for i,p in enumerate(parts) if ring[-1] in (p[0],p[-1])]
 assert len(matches)==1, 'unclosed or ambiguous ring'
 i,p=matches[0];del parts[i];ring+=p[1:]
assert ring[0]==ring[-1] and len(set(ring))==len(ring)-1
coordinates=[ns[n] for n in ring]
xs,ys=zip(*coordinates)
feature=dict(type='Feature',bbox=[min(xs),min(ys),max(xs),max(ys)],properties=dict(relation=3154746,version=r.get('version'),source='https://api.openstreetmap.org/api/0.6/relation/3154746/full',source_sha256=hashlib.sha256(Path('boundary.osm').read_bytes()).hexdigest()),geometry=dict(type='Polygon',coordinates=[coordinates]))
print(json.dumps(dict(type='FeatureCollection',features=[feature])))
