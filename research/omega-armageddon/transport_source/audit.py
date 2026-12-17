"""Independent WGS84 source audit. Not a native MP0 transport encoder."""
import argparse
from collections import Counter, defaultdict
import ctypes as c
from hashlib import sha256
import json
from pathlib import Path
import xml.etree.ElementTree as ET


def inverse_function(library):
    p=c.CDLL(library)
    double, ptr=c.c_double,c.POINTER(c.c_double)
    p.geod_init.argtypes=[ptr,double,double]
    p.geod_inverse.argtypes=[ptr,double,double,double,double,ptr,ptr,ptr]
    p.geod_init.restype=p.geod_inverse.restype=None
    state=(double*128)()
    p.geod_init(state,6378137.,1/298.257223563)
    def distance(a,b):
        result=double()
        p.geod_inverse(state,*a,*b,c.byref(result),None,None)
        return round(result.value*1000)
    return distance


def audit(raw, ledger, distance):
    if sha256(raw).hexdigest()!=ledger['source_sha256']:
        raise ValueError('source hash mismatch')
    root=ET.fromstring(raw)
    def index(kind):
        entries=root.findall(kind)
        d={int(e.attrib['id']):e for e in entries}
        if len(d)!=len(entries):raise ValueError('duplicate '+kind)
        return d
    def tags(e):
        items=[(x.attrib['k'],x.attrib['v']) for x in e.findall('tag')]
        d=dict(items)
        if len(items)!=len(d):raise ValueError('duplicate source tag')
        return d
    nodes,ways=index('node'),index('way')
    coords={k:tuple(float(e.attrib[t]) for t in ('lat','lon')) for k,e in nodes.items()}
    refs={k:[int(x.attrib['ref']) for x in e.findall('nd')] for k,e in ways.items()}
    way_tags={k:tags(e) for k,e in ways.items()}
    selected=defaultdict(set)
    used=set()
    lengths=[]
    direct,access,cond,restr=Counter(),Counter(),Counter(),Counter()
    for w,i,a,b in ledger['retained_way_segment_node_ids']:
        pair=refs[w][i:i+2]
        if i<0 or i in selected[w] or pair not in ([a,b],[b,a]):
            raise ValueError('source edge identity mismatch')
        selected[w].add(i)
        used.update(pair)
        lengths.append(distance(*(coords[k] for k in pair)))
        t=way_tags[w]
        direct['qualified' if any(k.startswith('oneway:') for k in t)
               else t.get('oneway') if t.get('oneway') in ('yes','no','-1')
               else 'unknown']+=1
        k=next((k for k in ('motorcar','motor_vehicle','vehicle','access') if k in t),None)
        access[f'{k}={t[k]}' if k else 'unknown']+=1
        cond['tag_present' if any(k.endswith(':conditional') for k in t) else 'none']+=1
    if not lengths or len(lengths)!=ledger['selected_segment_count']:
        raise ValueError('source row count mismatch')
    omitted_metric=[]
    for w,i,reason in ledger['excluded_segments']:
        if reason not in ('zero_quantized_length','zero_length_quantized'):
            continue
        a,b=refs[w][i:i+2]
        if i<0 or i in selected.get(w,()):
            raise ValueError('invalid excluded source occurrence')
        omitted_metric.append(distance(coords[a],coords[b]))
    omitted=dict(count=len(omitted_metric),zeros=omitted_metric.count(0))
    if omitted_metric:
        omitted.update(minimum=min(omitted_metric),maximum=max(omitted_metric))
    for e in index('relation').values():
        t=tags(e)
        if not(t.get('type','').startswith('restriction') or any(k.split(':')[0]=='restriction' for k in t)):
            continue
        members=[(m.get('type'),int(m.get('ref'))) for m in e.findall('member')]
        restr['all']+=1
        if not any((k=='way' and j in selected) or (k=='node' and j in used) for k,j in members):
            continue
        restr['touching_selected']+=1
        full=all((k=='way' and j in selected and len(selected[j])==len(refs[j])-1)
                 or (k=='node' and j in used) for k,j in members)
        restr['all_members_retained_not_semantically_proven' if full else 'not_all_members_retained']+=1
    return dict(edges=len(lengths),metric_mm=dict(minimum=min(lengths),maximum=max(lengths),sum=sum(lengths),zeros=lengths.count(0)),
                source_sha256=ledger['source_sha256'],distance_model='WGS84_PROJ_KARNEY',direction=direct,access=access,
                conditional=cond,restrictions=restr,zero_quantized_source_metric_mm=omitted,native_serialized=False,release='NO_GO')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('source',type=Path)
    p.add_argument('candidate',type=Path,help='geometry build directory')
    p.add_argument('--library',default='libproj.so.25')
    a=p.parse_args()
    r=json.loads((a.candidate/'LAB_REVISION.json').read_text())
    if (sha256((a.candidate/'Region.NON_DRIVABLE_FIXTURE.mp0lab').read_bytes()).hexdigest()!=r['artifact']['sha256']
            or r['release']!='NO_GO' or r['drivable'] is not False):
        raise ValueError('wrong candidate revision')
    print(json.dumps(audit(a.source.read_bytes(),r['source'],inverse_function(a.library)),indent=2,sort_keys=True))
