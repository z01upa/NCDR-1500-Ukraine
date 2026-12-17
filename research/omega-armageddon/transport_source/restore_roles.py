"""Use pinned national PBF to explain missing roles in selected OSM relations.

Diagnostic only: does not write road resources, predict legal turns or infer access.
"""
import argparse
from collections import Counter, defaultdict
from hashlib import file_digest, sha256
import json
from pathlib import Path
import xml.etree.ElementTree as ET

from role_chain import transitions

PBF_PIN = '82c23adb881ae522359af9fc11a2b95077ab089dd1d156ee38bb9bf0833e8dad'
KINDS = {'n': 'node', 'w': 'way', 'r': 'relation'}
ROLES = frozenset({'from', 'via', 'to'})


def unique_index(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError('duplicate source identity')
        result[key] = value
    return result


def subsequence(small, full):
    it = iter(full)
    return all(any(item == x for x in it) for item in small)


def roles(members):
    return {role for _, _, role in members}


def provenance(clipped, original):
    if original is None:
        return 'no_pinned_relation'
    a_version, a_tags, a_members = clipped
    b_version, b_tags, b_members = original
    if a_version != b_version:
        return 'different_relation_version'
    if a_tags != b_tags:
        return 'different_relation_tags'
    if not subsequence(a_members, b_members):
        return 'not_ordered_member_subset'
    return 'exact_pbf_members' if a_members == b_members else 'strict_pbf_member_subset'


def relation_status(clipped, original):
    base = provenance(clipped, original)
    if base not in ('exact_pbf_members','strict_pbf_member_subset'):
        return base
    if not ROLES <= roles(original[2]):
        return 'already_missing_roles_upstream'
    return 'required_roles_restored'


def tag_profile(tags):
    if any('conditional' in k.split(':') for k in tags if k.startswith('restriction')):
        return 'conditional_unresolved'
    if 'except' in tags:
        return 'except_unresolved'
    if any(k.startswith('restriction:') for k in tags):
        return 'mode_specific_unresolved'
    return 'unqualified_spelling_not_legal_proof'


def audit(clipped, mp0, receipt, archive_rels, archive_ways):
    s = receipt['source']
    if (sha256(clipped).hexdigest() != s['source_sha256'] or
            sha256(mp0).hexdigest() != receipt['artifact']['sha256'] or
            receipt['drivable'] is not False or receipt['release'] != 'NO_GO'):
        raise ValueError('candidate revision')
    selected = defaultdict(set)
    src = ET.fromstring(clipped)
    ways = unique_index((int(w.attrib['id']), tuple(int(n.attrib['ref']) for n in w.findall('nd')))
                        for w in src.findall('way'))
    for w, i, a, b in s['retained_way_segment_node_ids']:
        if i < 0 or i in selected[w] or ways[w][i:i+2] not in ((a,b), (b,a)):
            raise ValueError('bad retained occurrence')
        selected[w].add(i)
    if sum(map(len, selected.values())) != s['selected_segment_count']:
        raise ValueError('wrong candidate count')
    node_ids = {int(n.attrib['id']) for n in src.findall('node')}
    relation_ids = {int(r.attrib["id"]) for r in src.findall("relation")}
    all_clipped = extract_restrictions(src)
    missing = {k:v for k,v in all_clipped.items() if not ROLES <= roles(v[2])}
    all_relations_provenance = Counter(provenance(clipped, archive_rels.get(ident))
                                      for ident, clipped in all_clipped.items())
    insufficient_role_patterns = Counter()
    deficient_provenance = Counter()
    topology, membership, source_match, qualification = Counter(), Counter(), Counter(), Counter()
    absent_roles = Counter()
    count = 0
    for ident, clip in missing.items():
        orig = archive_rels.get(ident)
        status = relation_status(clip, orig)
        source_match[status] += 1
        deficient_provenance[provenance(clip, orig)] += 1
        if status == 'already_missing_roles_upstream':
            insufficient_role_patterns['+'.join(sorted(ROLES - roles(orig[2])))] += 1
        if status != 'required_roles_restored':
            continue
        count += 1
        _, tags, members = orig
        qualification[tag_profile(tags)] += 1
        for kind, ref, role in (Counter(members) - Counter(clip[2])).elements():
            absent_roles[role] += 1
            membership[f'added_{kind}_'+('present_in' if ref in {'node':node_ids,'way':ways,'relation':relation_ids}[kind]
                                          else 'outside')+'_clipped_entities'] += 1
        involved = {ref for kind, ref, _ in members if kind == 'way'}
        original_ways = {ref:archive_ways[ref] for ref in involved if ref in archive_ways}
        # Different way node sequences invalidate candidate segment ordinal mapping.
        if any(ref not in original_ways or original_ways[ref] != ways[ref]
               for ref in involved if ref in ways):
            topology['candidate_way_sequence_not_equal'] += 1
        else:
            status, _, _ = transitions(members, original_ways, selected)
            topology[status] += 1
    if count != sum(topology.values()):
        raise ValueError('inconsistent topology count')
    return dict(scope='exact_version_source_recovery_and_undirected_retained_chains',
                all_clipped_restrictions=len(all_clipped), all_relations_provenance=all_relations_provenance,
                missing_in_clipped=len(missing), cases=source_match, deficient_provenance=deficient_provenance,
                deficient_pbf_role_patterns=insufficient_role_patterns, recovered_role_occurrences=absent_roles,
                recovered_member_objects=membership, recovered_relation_tag_profiles=qualification,
                topology_after_recovery=topology, source_sha256=s['source_sha256'],
                mp0_sha256=receipt['artifact']['sha256'], nationwide_pbf_sha256=PBF_PIN,
                native_serialized=False, release='NO_GO')


def extract_restrictions(root):
    out = {}
    for r in root.findall('relation'):
        t = unique_index((k.attrib['k'],k.attrib['v']) for k in r.findall('tag'))
        if not (t.get('type','').startswith('restriction') or any(k.split(':')[0]=='restriction' for k in t)):
            continue
        m = tuple((a.attrib['type'],int(a.attrib['ref']),a.attrib['role']) for a in r.findall('member'))
        ident = int(r.attrib['id'])
        if ident in out:
            raise ValueError('duplicate relation')
        out[ident] = int(r.attrib['version']), t, m
    return out


def read_pbf(path, targets):
    import osmium
    def pbf_objects(kind, identities):
        return osmium.FileProcessor(str(path), kind).with_filter(osmium.filter.IdFilter(identities))
    relations = unique_index((e.id,(e.version,unique_index((t.k,t.v) for t in e.tags),
                               tuple((KINDS[m.type],m.ref,m.role) for m in e.members)))
                              for e in pbf_objects(osmium.osm.RELATION, targets))
    ways = {ref for ident, clip in targets.items() if not ROLES <= roles(clip[2])
            and relation_status(clip, relations.get(ident)) == 'required_roles_restored'
            for kind, ref, _ in relations[ident][2] if kind=='way'}
    references = unique_index((w.id,tuple(n.ref for n in w.nodes))
                              for w in pbf_objects(osmium.osm.WAY, ways)) if ways else {}
    return relations, references


def run(source, pbf, mp0, receipt):
    with pbf.open('rb') as stream:
        if file_digest(stream,'sha256').hexdigest()!=PBF_PIN:
            raise ValueError('national archive pin')
    clip = source.read_bytes()
    proof = json.loads(receipt.read_bytes())
    return audit(clip, mp0.read_bytes(), proof,
                 *read_pbf(pbf, extract_restrictions(ET.fromstring(clip))))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source','pbf','mp0','receipt'):
        parser.add_argument(name,type=Path)
    a=parser.parse_args()
    print(json.dumps(run(a.source,a.pbf,a.mp0,a.receipt), indent=2, sort_keys=True))
