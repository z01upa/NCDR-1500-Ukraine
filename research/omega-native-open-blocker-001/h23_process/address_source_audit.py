"""Count source-backed house labels against the exact H22 author search domain.

No output of address or OSM identity rows, no road snap, access approval or S8.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
from struct import iter_unpack, unpack_from
import sys
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "h22_process"))
from dual_search import BOUNDARY, SOURCE, GRAPH, name_policy, need, read_polygons
from shapely.geometry import LineString, Point, Polygon

RD = '21605885be4415ad67fbcc126093f5b4febbf61fb90433858bff37283f991108'
LEDGER = 'b5c33848cc1284677ed8aa92a865cf809724907443210173f219526c00eb822f'
CITY = ("KHARKIV", "PISOCHYN")
PINS = (SOURCE, RD, LEDGER, *BOUNDARY)

def sha(b):
    return sha256(b).hexdigest()

def file_sha(path):
    with path.open("rb") as f:
        from hashlib import file_digest
        return file_digest(f, 'sha256').hexdigest()

def inventory(source, rd_path, ledger_path, boundaries):
    paths = (source, rd_path, ledger_path, *boundaries)
    need(tuple(map(file_sha, paths)) == PINS, 'wrong source, RD, ledger or boundary revision')
    polygons = read_polygons([p.read_bytes() for p in boundaries])
    rd = rd_path.read_bytes()
    typ,n,size = unpack_from('<HII',rd,84)
    need(typ==4 and size==len(rd)==94+60*n,'unexpected RD table')
    city_name_to_rd = {}
    for i,(city,_,*rest) in enumerate(iter_unpack('<IIiiii36s',rd[94:])):
        k = (city,rest[-1].rstrip(b'\0'))
        need(city in (0,1) and k not in city_name_to_rd,'duplicate RD domain')
        city_name_to_rd[k] = i
    ledger = json.loads(ledger_path.read_bytes())
    need(ledger['summary']['mp0_sha256']==GRAPH and ledger['summary']['source_sha256']==SOURCE,'ledger provenance mismatch')
    # Use actual source road names as well as compiled keys, avoiding an alias match.
    road_occurrences = defaultdict(set)
    for way,ordinal,a,b,*_ in ledger['records']:
        road_occurrences[way].add((a,b))
    xy={}
    addr=[]
    roads=[]
    interpolation=[]
    it=iter(ET.iterparse(source,events=('start','end')))
    _,root=next(it)
    for ev,el in it:
        if ev!='end' or el.tag not in ('node','way','relation'):
            continue
        kind=el.tag
        identity=int(el.attrib['id'])
        if kind=='node':
            xy[identity]=(float(el.attrib['lon']),float(el.attrib['lat']))
        if kind=='node' and not len(el):
            root.remove(el)
            continue
        tags={v.attrib['k']: v.attrib['v'] for v in el.findall('tag')}
        refs=tuple(int(v.attrib['ref']) for v in el.findall('nd'))
        if tags.get('addr:housenumber'):
            addr.append((kind,identity,tags,refs))
        if kind=='way' and tags.get('addr:interpolation'):
            interpolation.append(refs)
        if kind=='way' and identity in road_occurrences and tags.get('name'):
            roads.append((identity,tags['name']))
        root.remove(el)
    street_source_literal=defaultdict(set)
    graph_nodes=defaultdict(set)
    for way, label in roads:
        policy=name_policy(label)
        if policy is None:
            continue
        for a,b in road_occurrences[way]:
            pa,pb=xy[a],xy[b]
            line=LineString([pa,pb])
            owners=[i for i,p in enumerate(polygons) if p.covers(line)]
            if len(owners)!=1:
                continue
            j=city_name_to_rd.get((owners[0], policy[1]))
            if j is not None:
                street_source_literal[j].add(policy[0])
                graph_nodes[j].update((a,b))
    out={name:Counter() for name in CITY}
    outside=Counter()
    labels=Counter()
    matched_nodes={}
    for k,i,t,refs in addr:
        if k=='node':
            g=Point(xy[i])
        elif k=='way' and len(refs)>=2 and all(n in xy for n in refs):
            g=Polygon([xy[n] for n in refs]) if len(refs)>=4 and refs[0]==refs[-1] else LineString([xy[n] for n in refs])
        else:
            outside['unresolved_geometry']+=1
            continue
        if not g.is_valid or g.is_empty:
            outside['invalid_geometry']+=1
            continue
        cities=[j for j,p in enumerate(polygons) if p.covers(g)]
        if len(cities)!=1:
            outside['not_wholly_in_exactly_one_city']+=1
            continue
        city=cities[0]; o=out[CITY[city]]
        o['source_house_objects']+=1
        policy=name_policy(t.get('addr:street',''))
        if not policy:
            o['missing_or_outside_street_key_policy']+=1
            continue
        literal, key=policy
        j=city_name_to_rd.get((city,key))
        if j is None:
            o['no_exact_RD_in_city']+=1
            continue
        if street_source_literal[j]!={literal}:
            o['no_unique_literal_source_match']+=1
            continue
        label=t['addr:housenumber'].strip()
        if not label:
            o['empty_label']+=1
            continue
        o['matched_house_objects']+=1
        o['decimal_house_labels']+=bool(re.fullmatch(r'[0-9]+',label))
        labels[(city,j,label)]+=1
        if k=='node':
            matched_nodes[i]=(city,j,label)
        object_nodes = {i} if k=='node' else set(refs)
        if object_nodes & graph_nodes[j]:
            o['shares_a_source_node_with_named_road']+=1
    for (city,j,label),multiplicity in labels.items():
        o=out[CITY[city]]; o['distinct_exact_city_street_label_keys']+=1
        o['keys_with_multiple_source_objects']+=multiplicity>1
    ranges = Counter(source_interpolation_ways=len(interpolation))
    for refs in interpolation:
        if len(refs)<2 or refs[0] not in matched_nodes or refs[-1] not in matched_nodes:
            ranges["missing_or_unmatched_named_endpoint"]+=1
            continue
        a,b=matched_nodes[refs[0]],matched_nodes[refs[-1]]
        if a[:2]!=b[:2] or not all(node in xy for node in refs) or not polygons[a[0]].covers(LineString([xy[node] for node in refs])):
            ranges["different_city_or_RD_or_unresolved_whole_geometry"]+=1
            continue
        ranges["both_endpoints_same_city_RD"]+=1
    return dict(interpolation=dict(ranges),scope='OSM house labels and city-scoped RD only; no approach point, legal access, curve or S8',
                source_sha256=SOURCE,graph_sha256=GRAPH,rd_sha256=RD,ledger_sha256=LEDGER,
                outside_or_unresolved=dict(outside),cities={c:dict(v) for c,v in out.items()},
                release='NO_GO',s8_emitted=False,iof_il_emitted=False,native_destination=False)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('source','rd','ledger','kharkiv_boundary','pisochyn_boundary'):
        p.add_argument(n,type=Path)
    a=p.parse_args()
    print(json.dumps(inventory(a.source,a.rd,a.ledger,(a.kharkiv_boundary,a.pisochyn_boundary)),sort_keys=True,indent=2))
