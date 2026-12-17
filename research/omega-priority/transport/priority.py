"""OSM source-turn compiler. No access grant, Siemens encoding or map mutation."""
import hashlib, csv, json, sys
from pathlib import Path
from collections import defaultdict, Counter
from xml.etree.ElementTree import iterparse
def require(ok):
    if not ok: raise ValueError('inconsistent source or topology')
def match(raw,sha):
    require(hashlib.sha256(raw).hexdigest()==sha)
def policy(turns, frm, to, rule):
    require(len(frm)==len(to)==1)
    a,b=frm[0],to[0]
    require((a,b) in turns)
    if rule.startswith('only_'):
        return {(u,v) for u,v in turns if u==a and v!=b}
    require(rule.startswith('no_'))
    return {(a,b)}
def run(root,out):
    file=root/'envelope-control/envelope.CIVIL_ONLY.osm'
    match(file.read_bytes(),'b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52')
    detail=(root/'resolution/transport-detail.private.json').read_bytes()
    match(detail,'5347108a262919800d1240b420a21e492a2762d2460bb7bb88acec9db260d58c')
    rows=[r for r in json.loads(detail)['relation_rows'] if r['status']=='PARTIAL_AT_VIA']
    missing=root/'confluence/missing-segments/Kharkiv-CONFLUENCE-437.csv'
    match(missing.read_bytes(),'35ebf603bf9b1e25fa0c0e5491676f0606a37280f10d6d66479d048cf5479c19')
    lost={(int(r['way_id']),int(r['segment_index_0'])):(int(r['node_a']),int(r['node_b'])) for r in csv.DictReader(missing.open(encoding='utf-8-sig')) if r['reason_code'].endswith('degree_above_4')}
    hubs={v for a,b in lost.values() for v in [a,b]}
    stars=defaultdict(dict)
    for event,w in iterparse(file):
        if w.tag!='way':continue
        if w.find("tag[@k='highway']") is not None:
            nd=[int(n.get('ref')) for n in w.findall('nd')]
            wid=int(w.get('id'))
            for i,(a,b) in enumerate(zip(nd,nd[1:])):
                for v in (a,b):
                    if v in hubs:stars[v][wid,i]=(a,b)
        w.clear()
    for k,(a,b) in lost.items():
        require(stars[a][k]==stars[b][k]==(a,b))
    result=[]; keys=set(); status=Counter(); kinds=Counter(); sites=set(); closure=set()
    for r in rows:
        m={role:v for role,ty,v in r['members']}
        v=m['via']; star=stars[v]; sites.add(v)
        closure.update(set(star)&lost.keys())
        f,t=([k for k in star if k[0]==m[role]] for role in ('from','to'))
        keys.update((set(f)|set(t))&lost.keys())
        rule=r['tags']['restriction']
        record=dict(id=r['relation'],version=r['version'],via=v,rule=rule,from_keys=f,to_keys=t)
        if len(f)!=1 or len(t)!=1:state='ambiguous'
        else:
            turns={(a,b) for a in star for b in star}
            blocked=policy(turns,f,t,rule)
            # Independent truth table on every ordered incidence including reversals
            for a,b in turns:
                expect=a[0]==m['from'] and ((b[0]==m['to']) != rule.startswith('only_'))
                require(((a,b) in blocked)==expect)
            record.update(forbidden_pairs=sorted(blocked),tested=len(turns))
            state='source_only';kinds[rule]+=1
        status[state]+=1;result.append(record)
    require(len(keys)==41 and len(lost)==242)
    payload=json.dumps(result,sort_keys=True,separators=(',',':')).encode()
    if out:Path(out).write_bytes(payload)
    return dict(scope='Source highway incidence only. Includes reverse, inaccessible and non-car possibilities; not a permission or Siemens turn encoding.',release='NO_GO',parent=json.loads(detail)['candidate_sha256'],source_table_sha256=hashlib.sha256(payload).hexdigest(),status=status,rules=kinds,priority_keys=len(keys),via_sites=len(sites),all_missing_at_via=len(closure),additional_missing_at_via=len(closure-keys),pair_checks=sum(r.get('tested',0) for r in result),blocked_by_rule_total=sum(len(r.get('forbidden_pairs',[])) for r in result))
if __name__=='__main__':print(json.dumps(run(Path(sys.argv[1]),sys.argv[2] if len(sys.argv)>2 else None),indent=2,sort_keys=True))
