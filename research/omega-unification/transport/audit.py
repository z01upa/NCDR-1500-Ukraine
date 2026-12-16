"""Frozen source access/length audit, not a router or a grant of access."""
import json,sys,hashlib,collections
from pathlib import Path
from xml.etree.ElementTree import iterparse
from priority import match,require
import slots
from vincenty import metres
from source_graph import directions,node_review,tags,ACCESS

def audit(source,chosen,edges):
    match(source.read_bytes(),'b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52')
    ways={w for w,i in chosen}; nodes={n for k in chosen for n in edges[k]}
    site={}; found={}; relations=[]
    for _,e in iterparse(source):
        typ=e.tag
        if typ=='node':
            n=int(e.get('id'))
            if n in nodes:site[n]=(e.get('version'),(float(e.get('lon')),float(e.get('lat'))),node_review(tags(e)))
        elif typ=='way':
            w=int(e.get('id'))
            if w in ways:found[w]=(e.get('version'),[int(n.get('ref')) for n in e.findall('nd')],tags(e))
        elif typ=='relation':
            ts=tags(e)
            if ts.get('type','').split(':')[0]=='restriction':
                members=[(m.get('type'),m.get('role'),int(m.get('ref'))) for m in e.findall('member')]
                if any((typ=='way' and i in ways) or (typ=='node' and role=='via' and i in nodes) for typ,role,i in members):
                    relations.append([int(e.get('id')),e.get('version'),members,ts])
        else:continue
        e.clear()
    require(set(found)==ways and set(site)==nodes)
    findings=[]; access=collections.Counter(); rule=collections.Counter(); oneway=collections.Counter(); profile=collections.Counter()
    for w,i in sorted(chosen):
        ver,refs,t=found[w]
        a,b=refs[i:i+2];require((a,b)==edges[w,i])
        adm,reason=directions(t)
        key=next((k for k in ACCESS if k in t),None)
        val=t.get(key)
        access[f'{key or "none"}={val or "unknown"}']+=1
        oneway[t.get('oneway','unknown')]+=1
        if site[a][2] or site[b][2]:profile['node_review']+=1;adm=();reason='node_review'
        rule[reason or 'explicit_pass_source_only']+=1
        mm=round(metres(site[a][1],site[b][1])*1000)
        word=(mm*3937+600000)//1200000
        require(0<word<1<<24)
        findings.append(dict(key=[w,i],way_version=ver,ends=[a,b],node_versions=[site[a][0],site[b][0]],access_key=key,access_value=val,oneway=t.get('oneway'),explicit_arcs=adm,status=reason,physical_mm=mm,experimental_length_word=word))
    encoded=json.dumps(dict(rows=findings,touched_relations=relations),sort_keys=True,separators=(',',':')).encode()
    return dict(scope='Frozen explicit-only prefilter; no unknown road treated as legally closed; no directions or lengths native-written; touched relations not resolved or granted',release='NO_GO',edges=len(findings),source_ways=len(ways),length_mm=[min(x['physical_mm'] for x in findings),max(x['physical_mm'] for x in findings)],experimental_word_span=[min(x['experimental_length_word'] for x in findings),max(x['experimental_length_word'] for x in findings)],governing_access=access,raw_oneway=oneway,node_constraints=profile,source_prefilter=rule,arc_count=sum(len(x['explicit_arcs']) for x in findings),touched_restrictions=len(relations),private_payload_sha256=hashlib.sha256(encoded).hexdigest())
def main():
    bound={}
    def trace(f,e,a):
        if f.f_code is slots.run.__code__ and e=='return':bound.update(f.f_locals)
        return trace
    sys.settrace(trace)
    try:slots.run(*map(Path,sys.argv[2:6]))
    finally:sys.settrace(None)
    print(json.dumps(audit(Path(sys.argv[1]),bound['chosen'],bound['all_edges']),sort_keys=True,indent=2))
if __name__=='__main__':main()
