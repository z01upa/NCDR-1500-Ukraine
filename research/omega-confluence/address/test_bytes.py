import json,sys
from pathlib import Path
from xml.etree import ElementTree as ET
from bridge import prepare,build,sha,parts,read,inflate,NAME
import struct
from alias_adapter import plan_aliases,digest
p=Path(sys.argv[1])/'evidence/omega-kharkiv'
summary=json.loads((p/'compiler/KHARKIV.json').read_bytes())
xml=(p/'source/Kharkiv.RESTRICTIONS.osm').read_bytes()
base=(p/'compiler/Region.NON_DRIVABLE_FIXTURE.mp0lab').read_bytes()
spec=json.loads((p/'address/KHARKIV.json').read_bytes())
labels=json.loads((p/'address/labels.json').read_bytes())
old,desc=prepare(xml,summary,base,spec,labels)
scan=ET.fromstring(xml); rows=summary['source']['retained_way_segment_node_ids']; way_ids={w for w,*_ in rows}
names={int(el.get('id')):el.find("tag[@k='name']") for el in scan.findall('way') if int(el.get('id')) in way_ids}
x,owners=next((x,sorted(w for w,t in names.items() if t is not None and t.get('v')==x)) for x in labels if sum(t is not None and t.get('v')==x for t in names.values())>=2)
alt=x+' (SYNTHETIC VARIANT)'
names[owners[0]].set('v',alt)
new_xml=ET.tostring(scan); rev=sha(new_xml);summary['source']['source_sha256']=rev
key=labels[x];labels[alt]=key
names={w:(t.get('v') if t is not None else None) for w,t in names.items()}
# Existing three-road fixture deliberately has OTHER named roads not in spec;
# supply complete named-road policy test fixture by removing unrelated names,
# which does not change geometry. This mirrors the classic fixture byte result.
for w,t in list(names.items()):
 if t and t not in labels:
  node=scan.find(f"way[@id='{w}']");node.remove(node.find("tag[@k='name']"));names[w]=None
new_xml=ET.tostring(scan);rev=sha(new_xml);summary['source']['source_sha256']=rev
proof=dict(id=123,version=7,kind='associatedStreet',name=x,name_uk=x,street=set(owners),houses={('n',99)})
manifest=dict(source_sha256=rev,relation_source_sha256='synthetic',groups=[dict(key=key,relation_id=123,relation_version=7,canonical_name=x,retained_way_sha256=digest(owners),retained_segment_sha256=digest(sorted(r for r in rows if r[0] in owners)))])
plan=plan_aliases(names,rows,labels.__getitem__,[proof],manifest,source_sha=rev,relation_source_sha='synthetic')
new,nextdesc=prepare(new_xml,summary,base,spec,None,approved_plan=plan)
assert old==new and desc==nextdesc
a=build(base,spec,old,desc);b=build(base,spec,new,nextdesc);assert a==b
_,pr,_,streams=parts(b[NAME]); total=0
for row,s in zip(pr,streams,strict=True):
 raw=inflate(s,row[5]);g=read(raw); refs=list(struct.iter_unpack('<HBII',g['sections'][8]))
 total+=len(refs)
assert total>0
bad=dict(plan,unresolved=[key])
try:prepare(new_xml,summary,base,spec,None,approved_plan=bad)
except ValueError:pass
else:raise AssertionError('unresolved gate bypass')
print(json.dumps(dict(equal_resources=len(b),physical_s8_records=total,original_s8_provenance_equal=True,unresolved_rejected=True,synthetic_relation=True)))
