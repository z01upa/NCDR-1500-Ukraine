#!/usr/bin/env python3
"""Reattach exact public PBF tags and touching turn relations to an OMEGA road subset.

Private outputs are evidence, not a road-legal route, a Siemens restriction encoding,
a claim of municipal/boundary completeness, or ready-to-drive data.
"""
import argparse
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from hashlib import file_digest, sha256
from importlib.metadata import version as package_version
from pathlib import Path
import json
import re
import subprocess
import xml.etree.ElementTree as ET
from xml.parsers.expat import ExpatError

BASE = 'bb77e78e59eed93179345b1d4cd2a11f5c69a387'
PBF = 'f2f0c87351f550609dce2a6650121c912fd4cdcf798a02aeb74b97b783244b9c'
SCHEMA = 'omega009-osm-semantics-v1'
PYOSMIUM = '4.2.0'
LIMIT = 128 << 20
PROFILE_LIMIT = 40 << 20
FIELDS = ('minlon', 'minlat', 'maxlon', 'maxlat')
NODE_KEYS = ('barrier', 'ford', 'access', 'vehicle', 'motor_vehicle', 'motorcar')
WAY_KEYS = ('oneway', 'junction', 'access', 'vehicle', 'motor_vehicle', 'motorcar',
            'bridge', 'tunnel', 'layer', 'ford')
INT = re.compile(r'[0-9]{1,19}\Z')
COORD = re.compile(r'-?\d{1,3}(?:\.\d{1,7})?\Z')
MEMBER = {'w': 'way', 'n': 'node', 'r': 'relation'}


def need(ok, why):
    if not ok:
        raise ValueError(why)


def digest(path):
    need(path.is_file() and not path.is_symlink(), 'expected ordinary file')
    with path.open('rb') as f:
        return file_digest(f, 'sha256').hexdigest()


def frozen(repo):
    head = subprocess.check_output(['git', '-C', str(repo), 'rev-parse', 'HEAD'], text=True).strip()
    need(head == BASE, 'use exact OMEGA 008 checkout')


def compact(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('utf-8')


def metric_digest(obj):
    return sha256(compact(obj)).hexdigest()


def integer(value, *, zero=False):
    need(isinstance(value, str) and INT.fullmatch(value), 'invalid OSM ID/version')
    n = int(value)
    need((0 if zero else 1) <= n <= 2**63-1, 'invalid OSM ID/version')
    return n


def coord(s, cap):
    need(isinstance(s, str) and COORD.fullmatch(s), 'invalid OSM coordinate')
    left, _, right = s.lstrip('-').partition('.')
    v = int(left)*10**7 + int(right.ljust(7, '0'))
    need(v <= cap*10**7, 'coordinate out of bounds')
    return -v if s.startswith('-') else v


def fmt(v):
    return f"{'-' if v<0 else ''}{abs(v)//10**7}.{abs(v)%10**7:07d}"


def tags_of(pairs):
    result = tuple(sorted(pairs))
    need(all(k for k, _ in result) and len(dict(result)) == len(result), 'duplicate or empty OSM tag')
    return result


@dataclass(frozen=True, slots=True)
class Obj:
    version: int
    data: tuple
    tags: tuple


@dataclass(frozen=True, slots=True)
class Selected:
    bbox: tuple
    nodes: dict
    ways: dict
    relations: dict


def parse_xml(path, expected, *, max_bytes=LIMIT):
    need(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= max_bytes,
         'OSM not an ordinary bounded file')
    data = path.read_bytes()
    need(0 < len(data) <= max_bytes and sha256(data).hexdigest() == expected, 'OSM SHA-256 mismatch')
    need(b'\0' not in data and b'<!' not in data, 'plain XML without DTD/entities/comments required')
    # Declaration/version, positive IDs, children and relations are intentionally parsed
    # separately from the prior read-only comparator.
    import io
    from xml.parsers.expat import ParserCreate
    stack, active, bbox, root = [], None, None, False
    groups = {k: {} for k in ('node', 'way', 'relation')}
    parser = ParserCreate()

    def start(k, a):
        nonlocal active, bbox, root
        if not stack:
            need(not root and k == 'osm' and a.get('version') == '0.6', 'bad OSM root')
            root = True
        elif stack == ['osm']:
            if k == 'bounds':
                need(bbox is None and set(a) == set(FIELDS), 'missing/invalid/duplicate bbox')
                bbox = tuple(coord(a.get(f), cap) for f, cap in zip(FIELDS, (180, 90, 180, 90)))
                need(bbox[0] < bbox[2] and bbox[1] < bbox[3], 'invalid bbox order')
            else:
                need(k in groups and a.get('visible', 'true') == 'true', 'unexpected/deleted OSM object')
                ident = integer(a.get('id'))
                need(ident not in groups[k], 'duplicate OSM object')
                known = {'id', 'version', 'visible'} | ({'lon', 'lat'} if k == 'node' else set())
                need(set(a) <= known, 'unexpected attributes; metadata is not silently removed')
                ver = integer(a.get('version'), zero=True)
                stuff = [coord(a.get('lon'),180),coord(a.get('lat'),90)] if k == 'node' else []
                active = ident,ver,stuff,[]
        elif len(stack) == 2 and stack[-1] in groups:
            _,_,stuff,tags = active
            if k == 'tag':
                need(set(a) == {'k','v'}, 'bad tags')
                tags.append((a['k'],a['v']))
            elif k == 'nd' and stack[-1] == 'way':
                need(set(a)=={'ref'},'bad node reference')
                stuff.append(integer(a['ref']))
            elif k == 'member' and stack[-1] == 'relation':
                need(set(a)=={'type','ref','role'} and a['type'] in groups,'bad relation member')
                stuff.append((a['type'],integer(a['ref']),a['role']))
            else:
                raise ValueError('bad OSM nesting')
        else:
            raise ValueError('bad OSM nesting')
        stack.append(k)

    def end(k):
        nonlocal active
        need(stack.pop() == k, 'invalid close')
        if stack==['osm'] and k in groups:
            i,v,stuff,tags=active
            groups[k][i]=Obj(v,tuple(stuff),tags_of(tags))
            active=None

    parser.StartElementHandler=start
    parser.EndElementHandler=end
    parser.CharacterDataHandler=lambda x: need(not x.strip(), 'unexpected XML character data')
    try:
        parser.ParseFile(io.BytesIO(data))
    except ExpatError as exc:
        raise ValueError('malformed OSM XML') from exc
    need(bbox and groups['node'] and groups['way'], 'empty/missing node or way scope')
    need(sum(map(len,groups.values())) <= 2_000_000, 'OSM object bound')
    need(all(len(w.data)>=2 and all(n in groups['node'] for n in w.data) and
             'highway' in dict(w.tags) for w in groups['way'].values()), 'missing/nonhighway way geometry')
    return Selected(bbox, **{k+'s':v for k,v in groups.items()})


def is_restriction(tags):
    d = dict(tags)
    return d.get('type', '').startswith('restriction') or any(k.startswith('restriction') for k in d)


def relation_scope(obj, nodes, ways, *, nested_reachable=False):
    # Even when complete, via-way and vehicle-specific conditions only carry evidence,
    # not open legal arcs. Comparator remains responsible for strict semantics.
    m = obj.data
    if any(k=='relation' for k,_,_ in m) or nested_reachable:
        return 'unresolved_nested_relation'
    if any((k=='node' and i not in nodes) or (k=='way' and i not in ways) for k,i,_ in m):
        return 'unresolved_external_member'
    if any(k=='way' and role=='via' for k,_,role in m):
        return 'unresolved_via_way'
    d = dict(obj.tags)
    if set(d) - {'type','restriction'} or d.get('type')!='restriction':
        return 'requires_policy_review'
    if len(m)!=3 or sorted((k,r) for k,_,r in m)!=[('node','via'),('way','from'),('way','to')]:
        return 'unresolved_member_roles'
    return 'complete_simple_structure_not_authorized'


def recover(source, selected):
    """Read exactly the objects selected by the previously compiled geometry profile."""
    import osmium
    need(package_version('osmium') == PYOSMIUM, 'pin pyosmium to the replay version')
    nodes, ways, restrictions = {}, {}, {}
    counts = Counter()
    for n in osmium.FileProcessor(source,osmium.osm.NODE).with_filter(osmium.filter.IdFilter(selected.nodes)):
        need(n.id not in nodes and n.location.valid() and n.visible, 'duplicate/unusable PBF node')
        prior=selected.nodes[n.id]
        row=Obj(n.version,(n.location.x,n.location.y),tags_of((t.k,t.v) for t in n.tags))
        need(row.version==prior.version and row.data==prior.data, 'node identity differs from pinned geometry')
        need(set(prior.tags)<=set(row.tags), 'selected node already overwrote source tags')
        counts['nodes_with_restored_tags']+=prior.tags!=row.tags
        counts['restored_node_tags']+=len(set(row.tags)-set(prior.tags))
        counts['restored_barrier_tags']+=(dict(row.tags).get('barrier') is not None and
                                       dict(prior.tags).get('barrier') is None)
        nodes[n.id]=row
    need(set(nodes)==set(selected.nodes), 'selected PBF node missing')
    for w in osmium.FileProcessor(source,osmium.osm.WAY).with_filter(osmium.filter.IdFilter(selected.ways)):
        need(w.id not in ways and w.visible, 'duplicate/unusable PBF way')
        row=Obj(w.version,tuple(n.ref for n in w.nodes),tags_of((t.k,t.v) for t in w.tags))
        need(row==selected.ways[w.id], 'way identity/ordered nodes or tags differ from pinned geometry')
        ways[w.id]=row
    need(set(ways)==set(selected.ways), 'selected PBF way missing')
    reverse, direct, seen = defaultdict(set), set(), set()
    for r in osmium.FileProcessor(source,osmium.osm.RELATION):
        need(r.id not in seen, 'duplicate PBF relation')
        seen.add(r.id)
        if not r.visible:
            continue
        members=tuple((MEMBER[m.type],m.ref,m.role) for m in r.members)
        if any((kind=='node' and ref in nodes) or (kind=='way' and ref in ways)
               for kind,ref,_ in members):
            direct.add(r.id)
        for k,i,_ in members:
            if k=='relation':
                reverse[i].add(r.id)
        tags=tags_of((t.k,t.v) for t in r.tags)
        if is_restriction(tags):
            restrictions[r.id]=Obj(r.version,members,tags)
    reachable=set(direct)
    queue=deque(direct)
    while queue:
        for parent in reverse.get(queue.popleft(), ()):
            if parent not in reachable:
                reachable.add(parent)
                queue.append(parent)
    exact={i:r for i,r in restrictions.items() if i in reachable}
    scope=Counter(relation_scope(r,nodes,ways,nested_reachable=i not in direct) for i,r in exact.items())
    counts.update(total_PBF_relations_examined=len(seen),
                  total_PBF_restriction_relations_examined=len(restrictions),
                  touching_restriction_relations=len(exact),
                  touching_via_nested_only=sum(i not in direct for i in exact),
                  nodes=len(nodes),ways=len(ways))
    return Selected(selected.bbox,nodes,ways,exact), dict(counts), dict(scope)


def render(path, selected):
    need(not path.exists() and not path.is_symlink() and path.parent.is_dir(),'fresh output required')
    with path.open('xb') as out:
        def emit(element):
            out.write(ET.tostring(element,encoding='utf-8')+b'\n')
        out.write(b'<?xml version="1.0" encoding="UTF-8"?>\n')
        out.write(b'<osm version="0.6" generator="OMEGA-009-private-semantic-evidence" '
                  b'attribution="https://www.openstreetmap.org/copyright">\n')
        emit(ET.Element('bounds',dict(zip(FIELDS,map(fmt,selected.bbox)))))
        for key, group in [('node',selected.nodes),('way',selected.ways),('relation',selected.relations)]:
            for i,r in sorted(group.items()):
                element=ET.Element(key,{'id':str(i),'version':str(r.version)})
                if key=='node':
                    element.attrib.update(lon=fmt(r.data[0]),lat=fmt(r.data[1]))
                elif key=='way':
                    for n in r.data:
                        ET.SubElement(element,'nd',{'ref':str(n)})
                else:
                    for kind,ref,role in r.data:
                        ET.SubElement(element,'member',{'type':kind,'ref':str(ref),'role':role})
                for k,v in r.tags:
                    ET.SubElement(element,'tag',{'k':k,'v':v})
                emit(element)
        out.write(b'</osm>\n')
    return {'bytes':path.stat().st_size,'sha256':digest(path)}


def relation_projection_hash(semantic):
    # Exact wire projection from the independent OMEGA 008 in-memory audit.
    return metric_digest({i:(r.data,dict(r.tags)) for i,r in semantic.relations.items()})


def run(repo_008,pbf,road_osm,road_sha256,semantic_output):
    frozen(repo_008)
    need(digest(pbf)==PBF,'wrong national PBF')
    selected=parse_xml(road_osm,road_sha256,max_bytes=PROFILE_LIMIT)
    need(not selected.relations,'geometry carrier must not have prior relations')
    semantic,counts,scopes=recover(pbf,selected)
    semantic_pin=render(semantic_output,semantic)
    back=parse_xml(semantic_output,semantic_pin['sha256'])
    need(back==semantic,'serialized semantics differ from authentic source')
    projection=relation_projection_hash(back)
    return {'schema':SCHEMA,'base_commit':BASE,'pyosmium':PYOSMIUM,
            'input':{'pbf_sha256':PBF,'road_xml_sha256':road_sha256},
            'semantic_xml':semantic_pin,'census':counts,'relation_scopes':scopes,
            'relation_projection_sha256':projection,
            'source_bbox_e7':list(selected.bbox),
            'exact_node_and_way_records':True,'exact_direct_and_transitive_touching_restriction_records':True,
            'routing_certified':False,'route_coverage_receipt_issued':False,
            'siemens_semantic_fields_written':False,'release':'NO_GO'}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('repo-008','pbf','road-osm','semantic-output'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--road-sha256',required=True)
    try:
        print(json.dumps(run(**vars(p.parse_args())),sort_keys=True,indent=2))
    except (ValueError, OSError, TypeError, subprocess.CalledProcessError) as e:
        p.exit(2,f'BLOCKED: {e}\n')


if __name__=='__main__':
    main()
