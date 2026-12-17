"""Compare source and retained undirected topology by OSM ID, never by coordinates."""
import argparse, hashlib, json, xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path

class Components:
    def __init__(self):
        self.parent = {}
        self.size = {}
    def root(self, n):
        while n != self.parent[n]:
            self.parent[n] = self.parent[self.parent[n]]
            n = self.parent[n]
        return n
    def add(self, a, b):
        for n in (a,b):
            if n not in self.parent:
                self.parent[n], self.size[n] = n, 1
        a,b = self.root(a),self.root(b)
        if a != b:
            if self.size[a] < self.size[b]: a,b=b,a
            self.parent[b] = a
            self.size[a] += self.size[b]

def source_edges(path, classes, bbox):
    nodes, ways = {}, []
    root = None
    for event, elem in ET.iterparse(path, events=('start','end')):
        if root is None:
            root=elem
            if root.tag!='osm': raise ValueError("expected XML OSM")
        if event!='end' or elem.tag not in ('node','way','relation'):
            continue
        if elem.tag=='node' and 'lat' in elem.attrib and 'lon' in elem.attrib:
            x,y=float(elem.get('lon')),float(elem.get('lat'))
            nodes[int(elem.get('id'))] = bbox is None or bbox[0]<=x<=bbox[2] and bbox[1]<=y<=bbox[3]
        elif elem.tag=='way':
            cl=next((t.get('v') for t in elem.findall('tag') if t.get('k')=='highway'),None)
            if cl and (not classes or cl in classes):
                ways.append((int(elem.get('id')),[int(n.get('ref')) for n in elem.findall('nd')]))
        root.remove(elem)
    counts=Counter()
    out={}
    for w, refs in ways:
        for i,(a,b) in enumerate(zip(refs,refs[1:])):
            if a not in nodes or b not in nodes:
                counts['missing_node']+=1
            elif not(nodes[a] and nodes[b]):
                counts['outside_or_crosses_bbox']+=1
            elif a==b:
                counts['same_osm_node']+=1
            elif (w,i) in out:
                raise ValueError('duplicate source way ordinal')
            else:
                out[w,i] = (a,b)
    return out,counts

def audit(before, after, limit):
    if any(k not in before or set(before[k])!=set(ab) for k,ab in after.items()):
        raise ValueError('retained edge outside selected scope or endpoint mismatch')
    left,right=Components(),Components()
    for a,b in before.values(): left.add(a,b)
    for a,b in after.values(): right.add(a,b)
    lnodes,rnodes=Counter(left.root(n) for n in left.parent),Counter(right.root(n) for n in right.parent)
    lmin,rmin={},{}
    for n in left.parent:
        r=left.root(n);lmin[r]=min(lmin.get(r,n),n)
    for n in right.parent:
        r=right.root(n);rmin[r]=min(rmin.get(r,n),n)
    le,re=Counter(),Counter()
    witnesses={}
    children=defaultdict(set)
    for k,(a,b) in before.items():
        l=left.root(a); le[l]+=1
        if k in after:
            r=right.root(a); children[l].add(r); re[r]+=1
        elif l not in witnesses or k<witnesses[l][:2]:
            witnesses[l]=(*k,a,b)
    classes=Counter()
    affected=[]
    for l,e in le.items():
        child=children[l]
        loss=e-sum(re[r] for r in child)
        state='REMOVED' if not child else 'FRAGMENTED' if len(child)>1 else 'TRIMMED' if loss else 'UNCHANGED'
        classes[state]+=1
        if loss:
            affected.append(dict(source_min_node=lmin[l], source_nodes=lnodes[l], source_edges=e,
                kept_components=len(child), excluded_edges=loss, classification=state,
                excluded_way_ordinal_source_nodes=witnesses[l], retained_examples=sorted(
                    ([rmin[r], rnodes[r], re[r]] for r in child), key=lambda x:(-x[2],x[0]))[:limit]))
    return dict(source=dict(components=len(le), nodes=len(left.parent),edges=len(before), largest_component_edges=max(le.values(),default=0)),
        retained=dict(components=len(re), nodes=len(right.parent),edges=len(after),largest_component_edges=max(re.values(),default=0)),
        source_component_fates=classes, excluded_edges=len(before)-len(after),
        affected_examples=sorted(affected,key=lambda x:(-x['source_edges'],x['source_min_node']))[:limit],
        release='NO_GO', semantics='Undirected topology only. No implicit connections from coordinate coincidences; no legal direction or access claim.')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('source',type=Path); p.add_argument('source_report',type=Path)
    p.add_argument('--bbox',type=float,nargs=4);p.add_argument('--class',dest='classes',action='append');p.add_argument('--examples',type=int,default=5)
    a=p.parse_args()
    if not 0<=a.examples<=100: p.error('examples must be 0..100')
    sha=hashlib.sha256()
    with a.source.open('rb') as f:
        for b in iter(lambda:f.read(2**20),b''): sha.update(b)
        source=sha.hexdigest()
        m=json.loads(a.source_report.read_text())['source']
        if source!=m['source_sha256']: raise ValueError('wrong source revision')
        f.seek(0)
        before,omitted=source_edges(f,a.classes,a.bbox)
    after={}
    for w,i,x,y in m['retained_way_segment_node_ids']:
        if (w,i) in after: raise ValueError('duplicate retained edge')
        after[w,i]=(x,y)
    print(json.dumps(dict(audit(before,after,a.examples),source_sha256=source,
        class_filter=sorted(set(a.classes or [])),bbox=a.bbox,pre_topology_exclusions=omitted),sort_keys=True,indent=2))
if __name__=='__main__': main()
