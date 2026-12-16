"""Eight protected-preview names: source topology and explicit name history only."""
import sys,json
from pathlib import Path
from hashlib import sha256
from collections import Counter,defaultdict
from xml.etree import ElementTree as ET
if not __debug__:raise RuntimeError('assertions required')
s,g,c,p=map(Path,sys.argv[1:])
s,g,c,p=(x.read_bytes() for x in (s,g,c,p))
assert sha256(s).hexdigest()=='b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52'
assert sha256(g).hexdigest()=='be2bd1307df9413e154c5d3021f168ed50903332334d17eeeb1ee12b4133c3fc'
assert sha256(c).hexdigest()=='782a76306b69be6e7553af6a4fe1e317e318b391be2fef2776eb5b35e34cd707'
g,c,p=map(json.loads,(g,c,p))
assert p['map_sha256']==c['candidate_sha256'] and p['activated'] is False
collisions=p['protected_preview']['collisions']
assert len(collisions)==8
labelgroup={name:k for k,v in collisions.items() for name in v}
edges=defaultdict(list)
for row in g['report']['source']['retained_way_segment_node_ids']+c['restored_source_incidence']:
    w,i,a,b=row[:4]
    edges[w].append((i,a,b))
groups=defaultdict(list)
for _,node in ET.iterparse(__import__('io').BytesIO(s)):
    if node.tag not in ('node','way','relation'):continue
    if node.tag=='way' and int(node.get('id')) in edges:
        tags={t.get('k'):t.get('v') for t in node.findall('tag')}
        name=tags.get('name')
        if name in labelgroup:
            rr=[int(x.get('ref')) for x in node.findall('nd')]
            for i,a,b in edges[int(node.get('id'))]:
                assert sorted(rr[i:i+2])==sorted((a,b))
                groups[labelgroup[name]].append((a,b,name,tags.get('old_name')))
    node.clear()
result={}
for k,rs in sorted(groups.items()):
    parent={n:n for a,b,*_ in rs for n in (a,b)}
    def root(n):
        while n!=parent[n]:
            parent[n]=parent[parent[n]]
            n=parent[n]
        return n
    for a,b,*_ in rs:parent[root(a)]=root(b)
    comp=defaultdict(Counter)
    holds=Counter()
    for a,b,n,old in rs:
        comp[root(a)][n]+=1
        if old=='Тимурівців вулиця':holds[n]+=1
    assert Counter(n for _,_,n,_ in rs)==collisions[k]
    result[k]=dict(components=len(comp),segments=len(rs),
                   mixed_component_sizes=sorted(sum(x.values()) for x in comp.values() if len(x)>1),
                   old_name_timurivtsiv_segments=sum(holds.values()))
assert len(result)==8 and sum(x['segments'] for x in result.values())==336
print(json.dumps(dict(release='NO_GO',map_sha256=c['candidate_sha256'],activated=False,
  official_rename_authority='https://kharkivoda.gov.ua/content/documents/808/80788/files/160517-01-11-zagal-181-rozp.pdf#page=5',
  groups=result),ensure_ascii=False,indent=2,sort_keys=True))
