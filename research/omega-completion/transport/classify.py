"""Resolve source turn incidences. Never grants access or writes native bytes."""
import sys, json, hashlib
from pathlib import Path
from collections import Counter, defaultdict
from xml.etree.ElementTree import iterparse
import slots
from priority import require, match


def arm(pair, via, direction, incoming):
    if pair.count(via) != 1:
        return 'invalid'
    forward = pair[1 if incoming else 0] == via
    if direction in ('no', '0', 'false'):
        return 'consistent'
    if direction in ('yes', 'true', '1', '-1'):
        return 'consistent' if forward != (direction == '-1') else 'opposed'
    return 'unspecified'


def classify(source, geo, receipt, omissions, turns):
    match(source.read_bytes(),'b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52')
    bound = {}
    def trace(f, event, value):
        if event == 'return' and f.f_code is slots.run.__code__:
            bound.update(f.f_locals)
    old = sys.getprofile()
    sys.setprofile(trace)
    try:
        slots.run(geo, receipt, omissions, turns)
    finally:
        sys.setprofile(old)
    chosen, edges = bound['chosen'], bound['all_edges']
    ways = {w for w, i in chosen}
    nodes = {v for k in chosen for v in edges[k]}
    stars = defaultdict(list)
    for k, ends in edges.items():
        for n in set(ends):
            stars[n, k[0]].append(k)
    tags, rows = {}, {}
    for _, e in iterparse(source):
        if e.tag not in ('node', 'way', 'relation'):
            continue
        i = int(e.get('id'))
        if e.tag == 'way':
            tags[i] = {x.get('k'): x.get('v') for x in e.findall('tag')}
        elif e.tag == 'relation':
            t = {x.get('k'): x.get('v') for x in e.findall('tag')}
            m = [(x.get('role'), x.get('type'), int(x.get('ref'))) for x in e.findall('member')]
            if t.get('type','').split(':')[0]=='restriction' and any(
                    (typ=='way' and ref in ways) or (typ=='node' and role=='via' and ref in nodes)
                    for role, typ, ref in m):
                require(sorted((a,b) for a,b,c in m)==[('from','way'),('to','way'),('via','node')])
                require(set(t)=={'type','restriction'} and i not in rows)
                lookup = {a:c for a,b,c in m}
                rows[i] = (e.get('version'), t['restriction'], lookup)
        e.clear()
    require(len(rows)==66 and len(chosen)==52)
    prior = {x['id']:x for x in json.loads(turns.read_bytes())}
    require(len(prior)==50 and prior.keys() <= rows.keys())
    counts, rules, checks = Counter(), Counter(), Counter()
    payload = []
    for i,(ver,rule,m) in sorted(rows.items()):
        via = m['via']
        arms = [sorted(stars[via,m[r]]) for r in ('from','to')]
        direct = [bool(set(a)&chosen) for a in arms]
        kind = ('both' if all(direct) else 'from' if direct[0] else 'to' if direct[1]
                else 'via_only' if via in nodes else 'other_part_of_way')
        counts[kind]+=1
        rules[rule]+=1
        if i in prior:
            p=prior[i]
            require(p['via']==via and rule==p['rule'] and str(p['version'])==ver)
            require(arms==[sorted(map(tuple,p[r])) for r in ('from_keys','to_keys')])
        statuses = [[arm(edges[k],via,tags[k[0]].get('oneway'),j==0)
                     for k in a] for j,a in enumerate(arms)]
        flat = sum(statuses,[])
        verdict = ('outside_graph' if not all(arms) else 'ambiguous' if max(map(len,arms))>1
                   else 'invalid' if 'invalid' in flat else 'opposed' if 'opposed' in flat
                   else 'unspecified' if 'unspecified' in flat else 'consistent')
        checks[verdict]+=1
        payload.append([i,ver,rule,kind,arms,statuses])
    return dict(release='NO_GO', prior_exact_matches=len(prior), role=counts, rules=rules,
                explicit_direction_only=checks, source_edges=len(chosen),
                highway=Counter(tags[w].get('highway') for w,i in chosen),
                witness_sha256=hashlib.sha256(json.dumps(payload,separators=(',',':')).encode()).hexdigest(),
                scope='Incidence and explicit oneway only. No native encoding, access grant or current road status.')
if __name__=='__main__':
    print(json.dumps(classify(*map(Path,sys.argv[1:])),sort_keys=True,indent=2))
