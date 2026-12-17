"""Read-only check of a predeclared laboratory path; never selects a route."""
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import sys
from xml.etree import ElementTree as ET

if not __package__:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    from policy import qualify
else:
    from .policy import qualify


def digest(blob):
    return sha256(blob).hexdigest()


def boolean(value):
    if type(value) is not bool:
        raise ValueError('explicit direction required')
    return value


def review(source,mp0,ledger,plan,expected):
    if {k:digest(v) for k,v in dict(source=source,mp0=mp0,ledger=ledger,plan=plan).items()}!=expected:
        raise ValueError('independent revision/path pins differ')
    data=json.loads(ledger)
    proof,rows=data['summary'],data['records']
    canon=json.dumps(rows,sort_keys=True,ensure_ascii=True,separators=(',',':')).encode()
    if (proof.get('schema')!='mp0-physical-crosswalk-v1' or proof.get('source_sha256')!=expected['source']
            or proof.get('mp0_sha256')!=expected['mp0'] or proof.get('records_sha256')!=digest(canon)
            or proof.get('release')!='NO_GO' or proof.get('address_inference') is not False):
        raise ValueError('route evidence ledger mismatch')
    recipe=json.loads(plan)
    if (type(recipe) is not dict or set(recipe)!={'schema','hops','turns'}
            or recipe['schema']!='reviewed-lab-path-v1' or type(recipe['hops']) is not list
            or not recipe['hops'] or len(recipe['hops'])>10000 or type(recipe['turns']) is not list):
        raise ValueError('invalid bounded review plan')
    route=[]
    for hop in recipe['hops']:
        if type(hop) is not list or len(hop)!=3 or any(type(x) is not int or x<0 for x in hop[:2]):
            raise ValueError('invalid physical traversal')
        route.append((hop[0],hop[1],boolean(hop[2])))
    wanted={(p,s) for p,s,_ in route}
    located={}
    for w,i,a,b,forward,u,v,copies in rows:
        for p,s,_,_ in copies:
            if (p,s) not in wanted:
                continue
            if (p,s) in located or type(forward) is not bool:
                raise ValueError('ambiguous physical traversal')
            located[p,s]=(w,i,a,b,forward,tuple(u),tuple(v))
    if set(located)!=wanted:
        raise ValueError('physical path slot absent')
    source_ways={row[0] for row in located.values()}
    ways={}
    iterator=iter(ET.iterparse(BytesIO(source),events=('start','end')))
    _,root=next(iterator)
    if root.tag!='osm':
        raise ValueError('expected OSM')
    for event,entry in iterator:
        if event!='end' or entry.tag not in ('node','way','relation'):
            continue
        if entry.tag=='way' and (w:=int(entry.attrib['id'])) in source_ways:
            tags=[(x.attrib['k'],x.attrib['v']) for x in entry.findall('tag')]
            if w in ways or len(dict(tags))!=len(tags):
                raise ValueError('ambiguous source policy')
            ways[w]=([int(x.attrib['ref']) for x in entry.findall('nd')],qualify(dict(tags)))
        root.remove(entry)
    if set(ways)!=source_ways:
        raise ValueError('missing source ways')
    directed=[]
    counts=Counter()
    for p,s,physical_forward in route:
        w,i,a,b,stored_forward,u,v=located[p,s]
        refs,access=ways[w]
        if refs[i:i+2]!=[a,b] or u==v:
            raise ValueError('source path occurrence drift')
        forward=stored_forward==physical_forward
        adequate=access=='explicit_both' or (forward and access=='explicit_forward') or (
                        not forward and access=='explicit_reverse')
        counts['source_direction_explicit' if adequate else 'source_direction_blocked_or_unknown']+=1
        directed.append((u,v) if physical_forward else (v,u))
    allowed={}
    for record in recipe['turns']:
        if (type(record) is not list or len(record)!=3 or type(record[0]) is not int
                or not 0<=record[0]<len(route)-1 or record[0] in allowed
                or record[1] not in ('confirmed_allowed','confirmed_forbidden')
                or type(record[2]) is not str or len(record[2])!=64
                or any(c not in '0123456789abcdef' for c in record[2])):
            raise ValueError('invalid independent transition disposition')
        allowed[record[0]]=record[1]
    for i,((_,exit_key),(enter_key,_)) in enumerate(zip(directed,directed[1:])):
        if exit_key!=enter_key:
            counts['discontinuous_physical_key']+=1
        else:
            counts[allowed.get(i,'unreviewed_transition')]+=1
    return dict(scope='DECLARED_LAB_PATH_ONLY',hops=len(route),transitions=len(route)-1,
                counts=dict(counts),pins=expected,
                all_hops_explicit_and_turns_declared=bool(counts['source_direction_explicit']==len(route)
                                                and counts['confirmed_allowed']==len(route)-1),
                safe_routing_confirmed=False,native_accepted=False,release='NO_GO')


if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    for key in ('source','mp0','ledger','plan','pins'):
        parser.add_argument(key,type=Path)
    args=parser.parse_args()
    print(json.dumps(review(*(getattr(args,k).read_bytes() for k in ('source','mp0','ledger','plan')),
                            json.loads(args.pins.read_bytes())),indent=2,sort_keys=True))
