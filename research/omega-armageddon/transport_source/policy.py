"""A fail-closed car-tag qualification, not legal advice or native routing flags."""
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from xml.etree import ElementTree as ET

MODES=('motorcar','motor_vehicle','vehicle','access')
DIRECTION=('oneway:motorcar','oneway:motor_vehicle','oneway:vehicle','oneway')


def qualify(tags):
    relevant=(*MODES,'oneway')
    if any(k.startswith(tuple(x+':' for x in relevant))
           and (k.endswith(':conditional') or ':forward' in k or ':backward' in k)
           for k in tags):
        return 'conditional_or_directional_unresolved'
    oneway=next((tags[k] for k in DIRECTION if k in tags),None)
    access=next((tags[k] for k in MODES if k in tags),None)
    if access=='no':
        return 'explicit_no'
    if access!='yes':
        return 'unresolved_access'
    return {'yes':'explicit_forward','-1':'explicit_reverse','no':'explicit_both'}.get(oneway,'unresolved_direction')


def audit(source,mp0,receipt):
    record=receipt['source']
    if (receipt.get('release')!='NO_GO' or receipt.get('drivable') is not False
            or record['source_sha256']!=sha256(source).hexdigest()
            or receipt['artifact']['sha256']!=sha256(mp0).hexdigest()):
        raise ValueError('source or candidate revision mismatch')
    used={row[0] for row in record['retained_way_segment_node_ids']}
    ways={}
    for way in ET.fromstring(source).findall('way'):
        w=int(way.attrib['id'])
        if w not in used:
            continue
        tags=[(t.attrib['k'],t.attrib['v']) for t in way.findall('tag')]
        if w in ways or len(dict(tags))!=len(tags):
            raise ValueError('duplicate way or tag')
        ways[w]=([int(n.attrib['ref']) for n in way.findall('nd')],qualify(dict(tags)))
    out=Counter()
    seen=set()
    for w,i,a,b in record['retained_way_segment_node_ids']:
        refs,result=ways[w]
        if type(i) is not int or i<0 or (w,i) in seen or refs[i:i+2] not in ([a,b],[b,a]):
            raise ValueError('not one exact source occurrence')
        seen.add((w,i));out[result]+=1
    if len(seen)!=record['selected_segment_count']:
        raise ValueError('source coverage count')
    return dict(counts=dict(out),scope='EXPLICIT_OSM_TAG_QUALIFICATION_ONLY',
                road_legal_access_confirmed=False,native_serialized=False,
                source_sha256=record['source_sha256'],mp0_sha256=receipt['artifact']['sha256'],release='NO_GO')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('source','mp0','receipt'):
        p.add_argument(k,type=Path)
    a=p.parse_args()
    print(json.dumps(audit(a.source.read_bytes(),a.mp0.read_bytes(),
                           json.loads(a.receipt.read_bytes())),sort_keys=True,indent=2))
