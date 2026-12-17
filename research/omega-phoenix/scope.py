"""Join restriction relation members to the exact retained OSM-derived graph. Not an encoder."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import sys
import xml.etree.ElementTree as ET


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def need(requirement, reason):
    if not requirement:
        raise ValueError(reason)


def audit(source, report):
    need(b'<!DOCTYPE' not in source.upper() and b'<!ENTITY' not in source.upper(), 'unexpected XML declaration')
    meta = report['source']
    need(sha(source) == meta['source_sha256'], 'unmatched source')
    root = ET.fromstring(source)
    need(root.tag == 'osm', 'wrong XML root')
    def index(kind):
        rows = root.findall(kind)
        result = {int(r.attrib['id']): r for r in rows}
        need(len(result) == len(rows), f'duplicate {kind}')
        return result
    def tags(row):
        entries = row.findall('tag')
        res = {r.attrib['k']: r.attrib['v'] for r in entries}
        need(len(entries) == len(res), 'duplicate item tags')
        return res
    nds, ways, rels = (index(x) for x in ('node','way','relation'))
    refs = {i: [int(ref.attrib['ref']) for ref in w.findall('nd')] for i,w in ways.items()}
    matched, incident, compiled_ids, active_nodes = {}, defaultdict(list), set(), set()
    for w,ordinal,a,b in meta['retained_way_segment_node_ids']:
        pair = refs[w][ordinal:ordinal+2]
        identity = (w,ordinal)
        need(type(ordinal) is int and ordinal >= 0 and a != b and sorted(pair)==sorted([a,b])
             and a in nds and b in nds and identity not in matched, 'unmatched retained edge')
        matched[identity] = pair
        compiled_ids.add(w)
        active_nodes.update(pair)
        for j in pair:
            incident[j].append((w, ordinal, pair[1] if pair[0]==j else pair[0]))
    need(len(matched)==report['artifact']['independent_logical_edges'], 'retained count disagrees with MP0 readback')
    rows = []
    for rid, relation in sorted(rels.items()):
        t = tags(relation)
        if not t.get('type','').startswith('restriction'):
            continue
        members = [[m.attrib['type'],int(m.attrib['ref']),m.attrib['role']] for m in relation.findall('member')]
        touched = sorted({i for kind,i,role in members if kind=='way' and i in compiled_ids})
        missing = [m for m in members if m[0] not in {'node','way','relation'} or
                   m[1] not in {'node':nds,'way':ways,'relation':rels}[m[0]]]
        roles = {role:[(kind,i) for kind,i,k in members if k==role] for role in ('from','via','to')}
        f,v,g = (roles[k] for k in ('from','via','to'))
        one_via_node = len(v)==1 and v[0][0]=='node'
        at = v[0][1] if one_via_node else None
        token = t.get('restriction','')
        variants = sorted(k for k in t if k not in ('type','restriction') and (k.startswith('restriction:') or k=='except'))
        outgoing_geom = incident[at]
        from_segments = [x for x in outgoing_geom if ('way',x[0]) in f]
        to_segments = [x for x in outgoing_geom if ('way',x[0]) in g]
        if missing:
            status = 'BLOCKED_MISSING_SOURCE_MEMBER'
        elif not touched and at not in active_nodes:
            status = 'NO_RETAINED_MEMBER_OR_VIA_NODE'
        elif not one_via_node or len(f)!=1 or f[0][0]!='way' or len(g)!=1 or g[0][0]!='way' or len(members)!=3:
            status = 'BLOCKED_UNRESOLVED_MEMBER_TOPOLOGY'
        elif variants or not token.startswith(('no_','only_')):
            status = 'BLOCKED_PROFILE_OR_SYNTAX'
        elif not from_segments or not to_segments:
            status = 'BLOCKED_CLIPPED_OR_NONINCIDENT_LEG'
        elif len(from_segments)!=1 or len(to_segments)!=1:
            status = 'BLOCKED_NONUNIQUE_VIA_INCIDENCE'
        else:
            status = 'EXACT_STRUCTURAL_INCIDENCE_ONLY'
        rows.append(dict(relation=rid, version=relation.get('version'), role_members=members, tagging=t,
                         missing=missing, touching_compiled_member_ways=touched,
                         via_node_in_graph=at in active_nodes,
                         non_directional_from_segments=[list(x) for x in sorted(from_segments)],
                         non_directional_to_segments=[list(x) for x in sorted(to_segments)], classification=status,
                         conditional_or_profile_fields=variants))
    need(set(meta['unencoded_restriction_ids'])=={r['relation'] for r in rows}, 'restriction inventory differs')
    return dict(schema='PHOENIX_OSM_RESTRICTION_SCOPE_1', source_sha256=sha(source),
                mp0_sha256=report['artifact']['sha256'], all_relation_records=len(rows),
                missing_source_member_relations=sum(bool(x['missing']) for x in rows),
                rows_with_retained_member_ways=sum(bool(x['touching_compiled_member_ways']) for x in rows),
                counts=dict(sorted(Counter(x['classification'] for x in rows).items())),
                rows=rows, native_transport_encoding=False, travel_authorization=False,
                release='NO_GO')


def main():
    a=argparse.ArgumentParser(description=__doc__)
    a.add_argument('xml',type=Path)
    a.add_argument('report',type=Path)
    args=a.parse_args()
    try:
        print(json.dumps(audit(args.xml.read_bytes(),json.loads(args.report.read_bytes())),indent=2,ensure_ascii=False,sort_keys=True))
    except (ValueError,KeyError,ET.ParseError,OSError) as exc:
        print(str(exc),file=sys.stderr)
        return 2
    return 0

if __name__=='__main__':
    raise SystemExit(main())
