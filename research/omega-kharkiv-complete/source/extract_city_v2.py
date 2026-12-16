"""Extract ODbL civil city features, with retained OSM references and no contributor identity."""
import hashlib,json,sys,tempfile,xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
import osmium
from shapely.geometry import shape,Point,LineString,Polygon
from shapely.prepared import prep
source,target=map(Path,sys.argv[1:])
boundary=json.load(open('boundary.geojson'))['features'][0]
poly=shape(boundary['geometry'])
if not poly.is_valid or not poly.area:raise ValueError('invalid city boundary')
check=prep(poly)
roads=set('motorway trunk primary secondary tertiary unclassified residential living_street service track road motorway_link trunk_link primary_link secondary_link tertiary_link'.split())
poi={'amenity':{'cafe','restaurant','ice_cream','library','cinema'},'shop':{'bakery','supermarket','convenience','books'},'tourism':{'museum','gallery'}}
wayids=set(); hw=Counter(); totals=Counter(); restr=Counter()
def allowed(o):
 return not any(o.tags.get(k) for k in ('military','defence','security','surveillance')) and o.tags.get('landuse')!='military' and o.tags.get('amenity') not in ('police','prison','courthouse','fire_station')
def address(o): return bool(o.tags.get('addr:housenumber'))
def civilian_poi(o): return any(o.tags.get(k) in v for k,v in poi.items())
class Select(osmium.SimpleHandler):
 def node(self,n):
  if not allowed(n) or not (address(n) or civilian_poi(n)) or not check.covers(Point(n.location.lon,n.location.lat)):return
  totals['address_node']+=address(n)
  totals['poi_node']+=civilian_poi(n)
  w.add_node(n)
 def way(self,a):
  h=a.tags.get('highway'); use=allowed(a)
  addr=use and address(a); p=use and civilian_poi(a)
  if not use or not (h or addr or p):return
  if any(not n.location.valid() for n in a.nodes):
   totals['source_way_missing_coord_national']+=1
   return
  points=[(n.lon,n.lat) for n in a.nodes]
  if len(set(points))<2:return
  geom=LineString(points)
  if geom.is_ring and (addr or p):
   area=Polygon(points)
   if area.is_valid:geom=area
  if not check.intersects(geom):return
  if h:hw[h]+=1
  if h in roads:wayids.add(a.id)
  totals['address_way']+=addr
  totals['poi_way']+=p
  if h in roads or addr or p:w.add_way(a)
 def relation(self,r):
  keys=[t.k for t in r.tags if t.k=='restriction' or t.k.startswith('restriction:')]
  if r.id==3154746:
   if str(r.version)!=boundary['properties']['version']:raise ValueError('boundary differs from snapshot')
   totals['boundary_in_snapshot']+=1
   w.add_relation(r)
  elif (r.tags.get('type')=='restriction' or bool(keys)) and any(m.type=='w' and m.ref in wayids for m in r.members):
   for k in keys:restr[k]+=1
   totals['restriction_relations']+=1
   totals['conditional_relations']+=any('conditional' in k.split(':') for k in keys)
   w.add_relation(r)
with tempfile.TemporaryDirectory() as tmp:
 raw=Path(tmp)/'city.osm'
 with osmium.BackReferenceWriter(raw,ref_src=source,overwrite=False,remove_tags=False,relation_depth=8) as w:
  Select().apply_file(str(source),locations=True,idx='flex_mem')
 ev=ET.iterparse(raw,events=('start','end'))
 _,root=next(ev)
 with target.open('xb') as out:
  out.write(b'<?xml version="1.0" encoding="UTF-8"?>\n<osm version="0.6" generator="civil_city_extract">\n')
  for event,e in ev:
   if event!='end' or e.tag not in ('node','way','relation'):continue
   for field in ('user','uid','changeset'):e.attrib.pop(field,None)
   e.tail=None
   out.write(ET.tostring(e,encoding='utf-8')+b'\n')
   root.clear()
  out.write(b'</osm>\n')
hashes={}
for p in (source,target,Path('boundary.geojson')):
 with p.open('rb') as f:hashes[p.name]=hashlib.file_digest(f,'sha256').hexdigest()
print(json.dumps(dict(road_ways=len(wayids),highway_class_counts=dict(hw),outside_encoder_class_ways=sum(v for k,v in hw.items() if k not in roads),counts=dict(totals),restriction_keys=dict(restr),sha256=hashes,scope='Full city polygon intersection; whole ways and linked dependency closure cross city boundary; not clipped or a release statement',license='ODbL; OpenStreetMap contributors'),sort_keys=True,indent=2))
