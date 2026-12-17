"""Account for omitted occurrences and affected ends without granting access."""
from collections import Counter,defaultdict
from decimal import Decimal
from hashlib import sha256
from pathlib import Path
import json
import sys
from xml.etree import ElementTree as ET

if not __package__:
    sys.path.insert(0,str(Path(__file__).resolve().parent))
    from policy import qualify
    from role_chain import transitions
else:
    from .policy import qualify
    from .role_chain import transitions


def gap_ends(retained,missing):
    if retained.keys()&missing.keys():
        raise ValueError('duplicate path occurrence')
    degree=Counter(n for ab in retained.values() for n in ab)
    endings=Counter(n for ab in missing.values() for n in ab if degree[n]==1)
    unique={}
    for key,ab in retained.items():
        for n in ab:
            if n in endings:
                if n in unique:
                    raise ValueError('nonunique cut end occurrence')
                unique[n]=key
    if any(v!=1 for v in endings.values()) or set(unique)!=set(endings):
        raise ValueError('nonunique omitted cut attribution')
    return unique


def analyze(source,mp0,receipt,expected):
    def digest(x):
        return sha256(x).hexdigest()
    pins={k:digest(x) for k,x in dict(source=source,mp0=mp0,receipt=receipt).items()}
    if pins!=expected:
        raise ValueError('independent pinned revision required')
    r=json.loads(receipt)
    if (r['source']['source_sha256']!=pins['source'] or r['artifact']['sha256']!=pins['mp0']
            or r.get('drivable') is not False or r.get('release')!='NO_GO'):
        raise ValueError('inconsistent detached revision')
    pairs=r['source']['retained_way_segment_node_ids']
    retained={(w,i):(a,b) for w,i,a,b in pairs}
    excluded=r['source']['excluded_segments']
    if len(retained)!=len(pairs) or any(reason!='zero_quantized_length' for _,_,reason in excluded):
        raise ValueError('unexpected graph admission scope')
    root=ET.fromstring(source)
    nodes={int(n.attrib['id']):(Decimal(n.attrib['lon']),Decimal(n.attrib['lat'])) for n in root.findall('node')}
    ways={}
    tags={}
    for e in root.findall('way'):
        w=int(e.attrib['id'])
        tt=[(t.attrib['k'],t.attrib['v']) for t in e.findall('tag')]
        if w in ways or len(dict(tt))!=len(tt):
            raise ValueError('duplicate source way/tag')
        ways[w]=tuple(int(n.attrib['ref']) for n in e.findall('nd'))
        tags[w]=dict(tt)
    missing={}
    for w,i,_ in excluded:
        ab=ways[w][i:i+2]
        if i<0 or len(ab)!=2 or ab[0]==ab[1] or (w,i) in missing:
            raise ValueError('wrong omitted occurrence')
        quant=lambda x:tuple(round(xy*100000) for xy in nodes[x])
        if quant(ab[0])!=quant(ab[1]):
            raise ValueError('omission no longer shares quantized point')
        missing[w,i]=ab
    for (w,i),ab in retained.items():
        if i<0 or ways[w][i:i+2] not in (ab,ab[::-1]):
            raise ValueError('wrong retained occurrence')
    ends=gap_ends(retained,missing)
    actual=set(missing)
    omitted_ways={w for w,_ in actual}
    by_way=defaultdict(set)
    for w,i in retained:
        by_way[w].add(i)
    counts=Counter()
    overlaps=0
    for rel in root.findall('relation'):
        t={x.attrib['k']:x.attrib['v'] for x in rel.findall('tag')}
        if not (t.get('type','').startswith('restriction') or any(k.split(':')[0]=='restriction' for k in t)):
            continue
        m=[(x.attrib['type'],int(x.attrib['ref']),x.attrib['role']) for x in rel.findall('member')]
        if not any(k=='way' and ref in omitted_ways for k,ref,_ in m):
            continue
        counts['shares_omitted_way']+=1
        def observer(full,kept):
            nonlocal overlaps
            overlaps+=sum(bool(actual.intersection(chain)) for _,chain in full)
        counts[transitions(m,ways,by_way,observe=observer)[0]]+=1
    return dict(scope='OMISSION_TRANSPORT_TAG_AND_EXACT_OCCURRENCE_AUDIT_ONLY',pins=pins,
                omitted=len(missing),artificial_ends=len(ends),
                exact_zero=sum(nodes[a]==nodes[b] for a,b in missing.values()),
                omitted_highway_classes=dict(Counter(tags[w].get('highway','unknown') for w,_ in missing)),
                omitted_access=dict(Counter(qualify(tags[w]) for w,_ in missing)),
                cuts_retained_access=dict(Counter(qualify(tags[w]) for w,_ in ends.values())),
                relations_on_omitted_ways=dict(counts),exact_turn_chain_overlaps=overlaps,
                turn_or_access_authorized=False,native_serialized=False,release='NO_GO')


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('source','mp0','receipt','pins'):
        p.add_argument(k,type=Path)
    a=p.parse_args()
    print(json.dumps(analyze(a.source.read_bytes(),a.mp0.read_bytes(),a.receipt.read_bytes(),
                             json.loads(a.pins.read_bytes())),sort_keys=True,indent=2))
