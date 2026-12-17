"""Run with pyosmium, ukraine-261215.osm.pbf and ROLES.json; evidence only."""
import sys,json,osmium,hashlib
from pathlib import Path
if not __debug__: raise RuntimeError('assertions required')
p,receipt=map(Path,sys.argv[1:])
with p.open('rb') as f:
 assert hashlib.file_digest(f,'sha256').hexdigest()=='82c23adb881ae522359af9fc11a2b95077ab089dd1d156ee38bb9bf0833e8dad'
a=json.loads(receipt.read_bytes())
rows=a['groups']['VULYTSIA VLADYSLAVA ZUBENKA']['without_direct_uk_history']
ways={w:n for w,v,n,old,r in rows}
assert len(ways)==11 and sum(ways.values())==40
roles={}
for rel in osmium.FileProcessor(str(p),osmium.osm.RELATION).with_filter(osmium.filter.TagFilter(('type','street'),('type','associatedStreet'))):
 for m in rel.members:
  if m.type=='w' and m.ref in ways:
   assert (rel.id,rel.version)==(2392672,67) and m.ref not in roles
   assert rel.tags.get('old_name')=='Тимурівців вулиця' and rel.tags.get('street:id')=='1750'
   roles[m.ref]=m.role
assert set(roles)==set(ways)
for w,v,n,old,r in rows:
 assert (roles[w],old)==(('street','Тимуровцев улица') if r else ('',''))
print(json.dumps(dict(release='NO_GO',activated=False,map_sha256=a['map_sha256'],source='© OpenStreetMap contributors ODbL',relation='2392672 v67',role_counts={k:sum(ways[i] for i,v in roles.items() if v==k) for k in ('street','')},note='Blank roles are NOT explicit street members. No identity propagation.'),ensure_ascii=False,indent=2))
