"""Offline diagnosis of repeated-way OSM via-node restrictions; never encodes rules."""
from collections import Counter
from pathlib import Path
from xml.etree.ElementTree import iterparse
import hashlib, json, sys
import binding
import turn_link

def classify(nodes, via, options):
    if not nodes or via not in nodes:
        return 'missing_source'
    expected = set()
    for i, (a,b) in enumerate(zip(nodes,nodes[1:])):
        if a==via or b==via:
            if a==b: return 'degenerate'
            expected.add((i,b==via))
    found = {(i,ends) for _,_,i,ends,_ in options}
    binding.need(found <= expected and len(found)==len(options))
    if not expected: return 'no_source_incidence'
    if found != expected: return 'incomplete_incidence'
    return 'complete_single_incidence' if len(expected)==1 else 'complete_multi_incidence'

def check(xml,ledger,mp0):
    base=binding.check(xml,ledger,mp0)
    slots=turn_link.index(json.loads(ledger.read_bytes())['physical_binding']['private_occurrence_rows'])
    ways={}; records=[]
    for _,x in iterparse(xml):
        if x.tag=='way':
            ways[int(x.get('id'))]=[int(n.get('ref')) for n in x.findall('nd')]
        elif x.tag=='relation':
            tags={k.get('k'):k.get('v') for k in x.findall('tag')}
            m=[(k.get('role'),k.get('type'),int(k.get('ref'))) for k in x.findall('member')]
            if tags.get('type','').split(':')[0]=='restriction' and sorted((r,t) for r,t,_ in m)==[('from','way'),('to','way'),('via','node')]:
                d={r:n for r,_,n in m}
                if d['from']==d['to']:
                    w,n=d['from'],d['via']
                    records.append([int(x.get('id')),classify(ways.get(w,[]),n,slots[w,n]),tags.get('restriction','<absent>'), any(k=='except' or k.startswith('restriction:') for k in tags)])
        if x.tag in ('node','way','relation'):x.clear()
    records.sort()
    return dict(candidate=base['candidate'],source=base['source'],ledger=base['ledger'],
                status='NO_GO',scope='Physical source occurrence completeness, not movement inference.',
                relations=len(records),class_counts=Counter(r[1] for r in records),
                rule_counts=Counter(r[2] for r in records),
                cross_counts=Counter(r[1]+'|'+r[2] for r in records),qualified=sum(r[3] for r in records),
                records_sha256=hashlib.sha256(json.dumps(records,separators=(',',':')).encode()).hexdigest())
if __name__=='__main__': print(json.dumps(check(*map(Path,sys.argv[1:])),sort_keys=True,indent=2))
