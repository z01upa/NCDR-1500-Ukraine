"""Bind missing turn chains to exact omitted source occurrences, not geometry or legal permissions."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import xml.etree.ElementTree as ET

from role_chain import transitions
from policy import qualify

NO = frozenset({'no_left_turn','no_right_turn','no_straight_on','no_u_turn','no_entry','no_exit'})
ONLY = frozenset({'only_left_turn','only_right_turn','only_straight_on','only_u_turn'})


def tag_class(tags):
    """Classify spelling only; never decide applicable or permitted driving."""
    qualifiers = any(k.startswith('restriction:') for k in tags) or 'except' in tags
    if qualifiers or tags.get('type') != 'restriction':
        return 'qualified_or_special_form'
    value = tags.get('restriction')
    if value in NO:
        return 'simple_no_spelling'
    if value in ONLY:
        return 'simple_only_spelling'
    return 'unrecognized_or_missing'


def missing_witnesses(chains, retained, omitted):
    """Return unique dependency sets and all known reasons per missing occurrence."""
    sets = {frozenset(edge for edge in edges if edge not in retained) for _, edges in chains}
    if not sets or frozenset() in sets:
        raise ValueError('expected exclusively missing chains')
    minimal = set()
    for needed in sorted(sets,key=len):
        if not any(other <= needed for other in minimal):
            minimal.add(needed)
    return minimal,{edge:omitted.get(edge,'not_in_candidate_source_scope')
                    for edge in set.union(set(),*minimal)}


def unique(pairs, kind):
    out={}
    for k,v in pairs:
        if k in out: raise ValueError('duplicate '+kind)
        out[k]=v
    return out


def audit(source, mp0, receipt):
    delim = receipt['source']
    if (sha256(source).hexdigest() != delim['source_sha256']
            or sha256(mp0).hexdigest() != receipt['artifact']['sha256']
            or receipt.get('release') != 'NO_GO' or receipt.get('drivable') is not False):
        raise ValueError('candidate revision')
    root = ET.fromstring(source)
    rows = unique(((int(w.attrib['id']),w) for w in root.findall('way')),'way')
    ways = {ident:tuple(int(n.attrib['ref']) for n in w.findall('nd')) for ident,w in rows.items()}
    selected, omitted = defaultdict(set), {}
    use = set()
    for w,i,a,b in delim['retained_way_segment_node_ids']:
        if (type(i) is not int or i<0 or w not in ways or (w,i) in use
                or ways[w][i:i+2] not in ((a,b),(b,a))):
            raise ValueError('invalid retained source occurrence')
        selected[w].add(i)
        use.add((w,i))
    if delim['selected_segment_count'] != len(use):
        raise ValueError('retained count')
    nonselected = delim.get('unsupported_or_nonroad_way_ids',[])
    out_of_scope = set(nonselected)
    if len(nonselected) != len(out_of_scope) or out_of_scope - ways.keys() or out_of_scope & selected.keys():
        raise ValueError('invalid unsupported/nonroad domain')
    for w,i,reason in delim['excluded_segments']:
        if (type(i) is not int or w not in ways or not 0<=i<len(ways[w])-1
                or (w,i) in use or (w,i) in omitted or not reason):
            raise ValueError('invalid omitted source occurrence')
        omitted[w,i]=reason
    by_state, clause, min_size, rel_reason = Counter(),Counter(),Counter(),Counter()
    required_reasons, possible_reasons, unique_omitted = Counter(),Counter(),{}
    required_roles, unique_tag_class = Counter(),{}
    blocked, seen = 0,set()
    for r in root.findall('relation'):
        ident = int(r.attrib['id'])
        if ident in seen:
            raise ValueError('duplicate relation')
        seen.add(ident)
        tags = unique(((a.attrib['k'],a.attrib['v']) for a in r.findall('tag')),'relation tag')
        if not (tags.get('type','').startswith('restriction') or any(k.split(':')[0]=='restriction' for k in tags)):
            continue
        members = tuple((a.attrib['type'],int(a.attrib['ref']),a.attrib['role']) for a in r.findall('member'))
        choices = []
        state, _, _ = transitions(members,ways,selected,observe=lambda all_, kept: choices.append((all_,kept)))
        by_state[state] += 1
        if state != 'zero_retained_chains':
            continue
        [(all_, kept)] = choices
        if kept:
            raise ValueError('inconsistent retained count')
        minimal, reasons = missing_witnesses(all_,use,omitted)
        blocked += 1
        clause[tag_class(tags)] += 1
        min_size[min(map(len,minimal))] += 1
        required = set.intersection(set(next(iter(minimal))), *minimal)
        for (w,i) in reasons:
            t=unique(((v.attrib['k'],v.attrib['v']) for v in rows[w].findall('tag')),'way tag')
            unique_tag_class[w,i]=(t.get('highway','(missing highway)'), qualify(t))
            if w in out_of_scope:
                if (w,i) in omitted:
                    raise ValueError('conflicting occurrence exclusion scopes')
                reasons[w,i] = 'unsupported_or_nonroad_way:'+t.get('highway','(missing highway)')
        unique_omitted.update(reasons)
        possible_reasons.update(reasons.values())
        for w,i in required:
            required_roles.update({role for kind, ref, role in members if kind=='way' and ref==w})
        required_reasons.update(reasons[k] for k in required)
        rel_reason.update(set(reasons.values()))
    return dict(scope='SOURCE_ROLE_CHAINS_OMISSION_CAUSE_ONLY',
                total_restrictions=sum(by_state.values()), by_state=by_state,
                blocked_relation_count=blocked, blocked_tag_spelling=clause,
                minimum_missing_occurrences_per_relation=min_size,
                distinct_missing_occurrences=len(unique_omitted),
                distinct_by_reason=Counter(unique_omitted.values()),
                distinct_vehicle_tag_qualifications=Counter(f'{h}:{v}' for h,v in unique_tag_class.values()),
                required_member_roles_counted_per_relation=required_roles,
                relations_touching_reasons=rel_reason,
                required_occurrences_by_reason_counted_per_relation=required_reasons,
                possible_occurrences_by_reason_counted_per_relation=possible_reasons,
                source_sha256=delim['source_sha256'], mp0_sha256=receipt['artifact']['sha256'],
                native_serialized=False, legal_maneuvers_confirmed=False, release='NO_GO')


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('source','mp0','receipt'):
        parser.add_argument(name,type=Path)
    args=parser.parse_args()
    print(json.dumps(audit(args.source.read_bytes(),args.mp0.read_bytes(),
                           json.loads(args.receipt.read_bytes())),sort_keys=True,indent=2))
