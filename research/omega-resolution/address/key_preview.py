"""Audit spelling-key variants without deciding street identity or writing address bytes."""
from collections import Counter,defaultdict
from hashlib import sha256
from pathlib import Path
from xml.etree import ElementTree as ET
import argparse
import json

from atlas_region import label

REVIEW_ONLY={
    'DOBRODETSKOHO':2391436,
    'KUTIEPOVA':3149080,
    'ANDRIIA OSHCHEPKOVA':1714655,
}

def preview(names, protected):
    before=defaultdict(Counter)
    for name,count in names.items():before[label(name)][name]+=count
    after=defaultdict(Counter)
    for key,values in before.items():
        for name,count in values.items():
            proposal=label(name,road=False) if len(values)>1 and key not in protected else key
            after[proposal][name]+=count
    assert sum(sum(x.values()) for x in before.values())==sum(sum(x.values()) for x in after.values())
    def compact(d):
        bad={k:dict(v) for k,v in sorted(d.items()) if len(v)>1}
        return dict(keys=len(d),collision_groups=len(bad),
                    affected_segments=sum(sum(v.values()) for v in bad.values()),collisions=bad)
    return compact(before),compact(after)

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    for x in ('source','geometry_receipt','confluence_receipt'):ap.add_argument(x,type=Path)
    args=ap.parse_args()
    if not __debug__:raise ValueError('run with assertions enabled')
    raws=[p.read_bytes() for p in (args.source,args.geometry_receipt,args.confluence_receipt)]
    s,g,c=raws
    assert sha256(s).hexdigest()=='b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52'
    assert sha256(g).hexdigest()=='be2bd1307df9413e154c5d3021f168ed50903332334d17eeeb1ee12b4133c3fc'
    assert sha256(c).hexdigest()=='782a76306b69be6e7553af6a4fe1e317e318b391be2fef2776eb5b35e34cd707'
    g,c=json.loads(g),json.loads(c)
    rows=g['report']['source']['retained_way_segment_node_ids']+c['restored_source_incidence']
    expect=defaultdict(dict)
    for w,i,a,b,*_ in rows:
        assert i not in expect[w]
        expect[w][i]=tuple(sorted((a,b)))
    tags=Counter(); seen=set()
    root=ET.fromstring(s)
    for item in root.findall('way'):
        w=int(item.attrib['id'])
        if w not in expect:continue
        assert w not in seen
        seen.add(w)
        pts=[int(n.attrib['ref']) for n in item.findall('nd')]
        assert all(tuple(sorted(pts[i:i+2]))==v for i,v in expect[w].items())
        name=item.find("tag[@k='name']")
        if name is not None:tags[name.attrib['v']]+=len(expect[w])
    assert seen==set(expect)
    old,new=preview(tags,REVIEW_ONLY)
    assert set(REVIEW_ONLY)<=set(old['collisions']) and set(REVIEW_ONLY)<=set(new['collisions'])
    print(json.dumps(dict(release='NO_GO',activated=False,map_sha256=c['candidate_sha256'],
      review_only_osm_relations=REVIEW_ONLY,baseline=old,protected_preview=new),sort_keys=True,indent=2,ensure_ascii=False))

if __name__=='__main__':main()
