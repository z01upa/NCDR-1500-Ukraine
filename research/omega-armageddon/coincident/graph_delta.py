"""Source-ID graphs, relative to declared union of included and filtered source edges."""
import json, sys
from collections import Counter
from pathlib import Path
from xml.etree.ElementTree import iterparse
from hashlib import file_digest
from decimal import Decimal

def receipt(folder):
    data=json.loads((folder/'LAB_REVISION.json').read_text())
    with (folder/'Region.NON_DRIVABLE_FIXTURE.mp0lab').open('rb') as f:
        if file_digest(f,'sha256').hexdigest()!=data['artifact']['sha256']:
            raise ValueError('artifact hash')
    rows=data['source']['retained_way_segment_node_ids']
    indexed={(w,i):(a,b) for w,i,a,b in rows}
    if len(rows)!=len(indexed) or len(rows)!=data['artifact']['independent_logical_edges']:
        raise ValueError('occurrence count')
    return data['source']['source_sha256'],indexed

def graph(rows, source):
    d=Counter()
    p={}
    def root(x):
        while p[x]!=x:
            p[x]=p[p[x]]; x=p[x]
        return x
    for u,v in rows.values():
        if u==v:continue
        d.update((u,v))
        p.setdefault(u,u); p.setdefault(v,v)
        p[root(u)]=root(v)
    return dict(edges=len(rows), nodes=len(d), components=len({root(n) for n in d}),
                artificial_dead_ends=sum(k==1 and source[n]>1 for n,k in d.items()))

def extract(path, wanted):
    targets={w for w,i in wanted}
    found={}; coords={}
    for _,e in iterparse(path):
        if e.tag=='way' and (w:=int(e.attrib['id'])) in targets:
            refs=[int(c.attrib['ref']) for c in e.findall('nd')]
            for i,ab in enumerate(zip(refs,refs[1:])):
                if (w,i) in wanted:
                    if (w,i) in found:raise ValueError('duplicate source way')
                    found[w,i]=ab
        if e.tag=='node':
            coords[int(e.attrib['id'])]=(e.attrib['lon'],e.attrib['lat'])
        if e.tag in ('node','way','relation'):e.clear()
    if wanted!=found.keys():raise ValueError('missing source records')
    return found,coords

def report(source, original, before, after=None):
    pin,old=receipt(original)
    with source.open('rb') as f:
        if file_digest(f,'sha256').hexdigest()!=pin:raise ValueError('OSM pin mismatch')
    exclusions=json.loads((original/'LAB_REVISION.json').read_text())['source']['excluded_segments']
    q={(w,i) for w,i,r in exclusions if r=='ambiguous_quantization'}
    absent,xy=extract(source,{(w,i) for w,i,r in exclusions})
    if absent.keys()&old.keys():raise ValueError('inconsistent original inclusion')
    total=old|absent
    deg=Counter(n for u,v in total.values() if u!=v for n in (u,v))
    def f(folder):
        p,rows=receipt(folder)
        if p!=pin or rows.keys()-total.keys() or any(total[k]!=ab and (k in old or total[k]!=ab[::-1]) for k,ab in rows.items()):raise ValueError('inconsistent scope or IDs')
        quant=Counter()
        def encode(node):
            return tuple(round(Decimal(s)*100000) for s in xy[node])
        for k in q:
            a,b=absent[k]
            quant[('zero_xy' if encode(a)==encode(b) else 'distinct_xy')+
                  ('_retained' if k in rows else '_omitted')]+=1
        return rows,dict(**graph(rows,deg), quant=dict(quant), new_reversed_source_endpoint_order=sum(k not in old and total[k]!=ab for k,ab in rows.items()))
    b,br=f(before)
    out={'scope':'receipt source-ID topology only', 'source_graph':graph(total,deg), 'baseline':br}
    if after:
        a,ar=f(after)
        if any(a.get(k)!=v for k,v in b.items()):raise ValueError('prior occurrence lost or changed')
        out.update(candidate=ar, added=len(a.keys()-b.keys()), lost=len(b.keys()-a.keys()))
    return out
if __name__=='__main__':
    print(json.dumps(report(*(Path(x) for x in sys.argv[1:])),indent=2))
