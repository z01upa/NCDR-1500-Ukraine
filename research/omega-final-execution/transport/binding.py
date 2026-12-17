"""Bind explicit OSM direction to the physical occurrence order without activating it."""
from collections import Counter
from pathlib import Path
from xml.etree.ElementTree import iterparse
import json,sys,hashlib

PINS=['b7cc34aca3cc7f7f492cc0b4d2fc19a65c8cf21b03387c9c36a8ee14501c9a52','7fec075f3cec1d035cf6341d3a801c9373d79d7538565d1b0e521398da926706','947b2d1b1980a148ae22bebbc409b17eec6ec18dc5329720d171a8e58da2c3c2']
def need(ok):
    if not ok:raise ValueError('revision or physical occurrence mismatch')

def policy(tags):
    levels=('motorcar','motor_vehicle','vehicle','access')
    direction={'yes':'forward','no':'both','-1':'backward'}.get(tags.get('oneway'),'unknown')
    access=next((tags[k] for k in levels if k in tags),None)
    if any(':' in k and k.split(':')[0] in levels+('oneway',) for k in tags):
        return 'unknown','qualified'
    return direction,{'yes':'explicit_yes','no':'explicit_no'}.get(access,'unresolved')

def apply(row,source,slots):
    w,i,_,u,v,a,b,mm,word,copies=row
    nodes,tags=source[w]
    need(i>=0 and nodes[i:i+2]==[u,v] and u!=v and mm>0 and word>0)
    need(len(copies)==len({a[0],b[0]}) and {x[0] for x in copies}=={a[0],b[0]})
    direct,access=policy(tags)
    counts=Counter()
    for p,j,fw,loc in copies:
        need(type(fw)==bool and j>=0 and (p,j) not in slots)
        seq=[(u,a),(v,b)]
        if not fw:seq.reverse()
        need(loc==[n for n,k in seq if k[0]==p])
        slots.add((p,j))
        orientation=direct
        if not fw and direct in ('forward','backward'):
            orientation='backward' if direct=='forward' else 'forward'
        counts['physical_'+orientation]+=1
        if not fw:counts['reversed_physical_storage']+=1
    counts['source_'+direct]+=1
    counts['access_'+access]+=1
    return counts

def check(xml,ledger,mp0):
    for p,digest in zip((xml,ledger,mp0),PINS,strict=True):
        with p.open('rb') as f:need(hashlib.file_digest(f,'sha256').hexdigest()==digest)
    ways={}
    for _,x in iterparse(xml):
        if x.tag=='way':
            ways[int(x.get('id'))]=([int(n.get('ref')) for n in x.findall('nd')],{k.get('k'):k.get('v') for k in x.findall('tag')})
        if x.tag in ('way','node','relation'):x.clear()
    rows=json.loads(ledger.read_bytes())['physical_binding']['private_occurrence_rows']
    slots=set();summary=Counter()
    for row in rows:summary.update(apply(row,ways,slots))
    need(len(slots)==111138)
    return dict(scope='Explicit tags and source occurrence projection only. No native direction coding or access, turn, route or safety inference.',release='NO_GO',source=PINS[0],ledger=PINS[1],candidate=PINS[2],logical=len(rows),physical=len(slots),counts=summary)

if __name__=='__main__':print(json.dumps(check(*map(Path,sys.argv[1:])),sort_keys=True,indent=2))
