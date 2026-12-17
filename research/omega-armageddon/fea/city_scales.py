"""Build all four road levels from an independently pinned explicit lab plan."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys
from xml.etree import ElementTree as ET

if not __package__:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
from city import city_plan
from factory import compile_data, source_plan, verify_plan


def policy(doc,proof,source,review,digest):
    if sha256(review).hexdigest()!=digest:
        raise ValueError('scale policy pin mismatch')
    def unique(pairs):
        result=dict(pairs)
        if len(result)!=len(pairs):
            raise ValueError('duplicate scale policy field')
        return result
    p=json.loads(review,object_pairs_hook=unique)
    if (set(p)!={'schema','source_sha256','mp0_sha256','classes','coarse_edge_rule'} or
            (p['schema'],p['source_sha256'],p['mp0_sha256'],p['coarse_edge_rule'])!=
            ('fea-reviewed-lab-scales-v1',sha256(source).hexdigest(),doc['mp0_sha256'],'exclude-and-report-spill')):
        raise ValueError('unreviewed scale policy or stale revision')
    classes=p['classes']
    if not isinstance(classes,list) or len(classes)!=3 or any(not isinstance(group,list) or not group or
            any(type(k) is not str or not k for k in group) or len(set(group))!=len(group) for group in classes):
        raise ValueError('explicit level class lists required')
    if not set(classes[2])<=set(classes[1])<=set(classes[0]):
        raise ValueError('reviewed classes must be nested')
    allowed_by_level=list(map(set,classes))
    root=ET.fromstring(source)
    highway={}
    for w in root.findall('way'):
        values=[t.attrib['v'] for t in w.findall('tag') if t.get('k')=='highway']
        if len(values)==1:
            highway[w.attrib['id']]=values[0]
    x,y,dx,dy,*_=doc['grid']
    counts=[Counter({'selected':len(doc['features'])}),Counter(),Counter(),Counter()]
    for f in doc['features']:
        h=highway.get(f['id'].split(':')[0])
        if h is None:
            raise ValueError('missing exact source highway class')
        a,b=f['geometry']['coordinates']
        lo=x+(a[0]-x)//dx*dx; bottom=y+(a[1]-y)//dy*dy
        closed=lo<=b[0]<=lo+dx and bottom<=b[1]<=bottom+dy
        for level,allowed in enumerate(allowed_by_level,1):
            if h not in allowed:
                counts[level]['excluded_by_reviewed_class']+=1
            elif level>=2 and not closed:
                counts[level]['excluded_by_coarse_cell_spill']+=1
            else:
                f['properties']['masks'][level]=1
                counts[level]['selected']+=1
    inventory=Counter()
    for kind in ('node','way','relation'):
        for objects in root.findall(kind):
            keys={t.get('k') for t in objects.findall('tag')}
            for key in keys & {'amenity','building','natural','waterway','landuse','leisure'}:
                inventory[kind+'_'+key]+=1
    return dict(proof,scope='RETAINED_ROADS_REVIEWED_LAB_SCALES',scale_policy_sha256=digest,
                level_selection=[dict(row) for row in counts],
                nonroad_source_tag_inventory=dict(inventory),nonroad_records_emitted=0,
                native_accepted=False)


def run(source,mp0,receipt,review,digest,raw=None):
    doc,proof=city_plan(source,mp0,receipt)
    proof=policy(doc,proof,source,review,digest)
    if raw is None:
        raw,counts=compile_data(doc)
    else:
        counts=verify_plan(raw,source_plan(doc))
    if counts!=[x.get('selected',0) for x in proof['level_selection']]:
        raise ValueError('graphic review count mismatch')
    return raw,dict(proof,level_records=counts,fea_sha256=sha256(raw).hexdigest(),fea_bytes=len(raw))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('source','mp0','receipt','review','output'):
        p.add_argument(k,type=Path)
    p.add_argument('--policy-sha256',required=True)
    p.add_argument('--verify',action='store_true')
    a=p.parse_args()
    if not a.output.name.endswith('.NON_DRIVABLE.fealab'):
        p.error('output must have .NON_DRIVABLE.fealab suffix')
    raw,proof=run(a.source.read_bytes(),a.mp0.read_bytes(),json.loads(a.receipt.read_bytes()),
                  a.review.read_bytes(),a.policy_sha256,a.output.read_bytes() if a.verify else None)
    if not a.verify:
        with a.output.open('xb') as f:
            f.write(raw)
    print(json.dumps(proof,sort_keys=True))
