"""Quantify what the existing MP0 structural compiler retains, before encoding."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

source=Path(sys.argv[1]); bounds=sys.argv[2:6]
if len(bounds)!=4:
    raise ValueError("W S E N required")
from osm_lab import derive, ROADS
raw=source.read_bytes()
_, pairs, _, meta=derive(raw,bounds)
retained=Counter(w for w,_ in pairs)
excluded=Counter()
for w,i,reason in meta['excluded_segments']:
    excluded[w]+=1
classes={}
skipped=set(meta['unsupported_or_nonroad_way_ids'])
for way in ET.fromstring(raw).findall('way'):
    t={x.attrib['k']:x.attrib['v'] for x in way.findall('tag')}
    if 'highway' not in t: continue
    wid=int(way.get('id')); n=max(0,len(way.findall('nd'))-1)
    v=classes.setdefault(t['highway'],Counter())
    v['source_segment_occurrences']+=n
    v['retained_for_geometry']+=retained[wid]
    v['excluded_by_geometry_filter']+=excluded[wid]
    v['unsupported_or_area']+=n if wid in skipped else 0
    if n!=retained[wid]+excluded[wid]+(n if wid in skipped else 0):
        raise ValueError('incomplete coverage partition')
totals=Counter()
for cls in classes.values():totals.update(cls)
print(json.dumps(dict(source_sha256=hashlib.sha256(raw).hexdigest(),bbox=bounds,
      totals=totals,classes=classes,geometric_exclusions=meta['exclusions'],
      node_count=meta['selected_node_count'],component_count=len(meta['component_sizes']),
      largest_components=meta['component_sizes'][:10],unencoded_restrictions=len(meta['unencoded_restriction_ids']),
      native_encoding=False,release='NO_GO',
      scope='Conservative structural forecast; dependency overlap and bbox fringe remain. Not a routing or city coverage certification.'),
      sort_keys=True,indent=2))
