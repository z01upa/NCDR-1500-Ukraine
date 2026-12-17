"""Classify retained source occurrences by both reviewed settlement boundaries."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

from shapely.geometry import shape,LineString
from shapely.prepared import prep
from union_source import stream,digest
from pisochyn_boundary import BOUNDARY_PIN

KHK_PIN='10125bd52bf074965229170f1cd999a1987aa02410cd3855bc1a43bf9887e2b8'

def run(source,receipt,kharkiv,piso):
    if (digest(kharkiv),digest(piso))!=(KHK_PIN,BOUNDARY_PIN):
        raise ValueError('wrong settlement polygon pins')
    area=[shape(json.loads(p.read_bytes())['features'][0]['geometry']) for p in (kharkiv,piso)]
    if any(not a.is_valid or a.area<=0 for a in area) or area[0].intersection(area[1]).area!=0:
        raise ValueError('overlapping or invalid settlement polygons')
    if area[0].boundary.intersection(area[1].boundary).length<=0:
        raise ValueError('expected shared boundary not present')
    check=list(map(prep,area))
    r=json.loads(receipt.read_bytes())
    if (r['release']!='NO_GO' or r['drivable'] is not False
            or r['source']['source_sha256']!=digest(source)):
        raise ValueError('wrong source receipt')
    rows=r['source']['retained_way_segment_node_ids']
    if len(rows)!=len({(w,i) for w,i,_,_ in rows}):
        raise ValueError('duplicate retained occurrence')
    wanted={n for _,_,a,b in rows for n in (a,b)}
    ways={w for w,_,_,_ in rows}
    nodes,names={},{}
    for el in stream(source):
        i=int(el.get('id'))
        if el.tag=='node' and i in wanted:
            if i in nodes:raise ValueError('duplicate node')
            nodes[i]=float(el.get('lon')),float(el.get('lat'))
        if el.tag=='way' and i in ways:
            label=[t.get('v') for t in el.findall('tag') if t.get('k')=='name']
            if len(label)==1:
                names[i]=label[0]
    if set(nodes)!=wanted:
        raise ValueError('retained nodes missing from source')
    classes=Counter()
    fullnames=[set(),set()]
    within_named=[0,0]
    for w,i,a,b in rows:
        line=LineString([nodes[a],nodes[b]])
        if not line.length:
            raise ValueError('zero-length retained source occurrence')
        covered=[p.covers(line) for p in check]
        if all(covered):
            tag='shared_boundary'
        elif any(covered):
            j=covered.index(True)
            tag=('KHARKIV','PISOCHYN')[j]+'_within'
            if w in names:
                fullnames[j].add(names[w]);within_named[j]+=1
        else:
            hits=[p.intersects(line) and a.intersection(line).length>0 for p,a in zip(check,area,strict=True)]
            tag=('crosses_both' if all(hits) else ('touches_KHARKIV_extent' if hits[0] else
                 'touches_PISOCHYN_extent' if hits[1] else 'external_context'))
        classes[tag]+=1
    return {'scope':'RETAINED_OCCURRENCE_CLASSIFICATION_NOT_SOURCE_COVERAGE',
            'source_sha256':r['source']['source_sha256'],'logical_edges':len(rows),
            'classes':dict(classes),'source_name_counts_fully_within':dict(zip(('KHARKIV','PISOCHYN'),map(len,fullnames))),
            'named_occurrences_fully_within':dict(zip(('KHARKIV','PISOCHYN'),within_named)),
            'release':'NO_GO'}

if __name__=='__main__':
    print(json.dumps(run(*map(Path,sys.argv[1:])),sort_keys=True,indent=2))
