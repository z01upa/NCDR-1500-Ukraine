"""Independent readback. libosmium parses the OPL overlay; no use of the writer parser."""
import argparse,collections,hashlib,json
from pathlib import Path
import osmium
def parse(p):
    ans={}
    for e in osmium.FileProcessor(osmium.io.File(str(p),'opl')):
        k=e.type_str(),e.id
        if k in ans or not e.visible:raise ValueError('duplicate or deleted object')
        if k[0]=='n':
            if not e.location.valid():raise ValueError('invalid coordinate')
            children=(); value=(e.location.x,e.location.y)
        elif k[0]=='w':children=tuple(('n',n.ref) for n in e.nodes);value=()
        elif k[0]=='r':children=tuple((m.type,m.ref) for m in e.members);value=tuple(m.role for m in e.members)
        else:raise ValueError('unexpected object')
        ans[k]=(e.version,tuple(sorted(dict(e.tags).items())),value,children)
    return ans
def verify(out):
    out=Path(out);r=json.loads((out/'receipt.json').read_bytes())
    if set(r['output_sha256'])!={'scoped-closure.opl','restored.opl'}:raise ValueError('inventory')
    for name,want in r['output_sha256'].items():
        with (out/name).open('rb') as s:
            if hashlib.file_digest(s,'sha256').hexdigest()!=want:raise ValueError('wrong bytes')
    gross=parse(out/'scoped-closure.opl');diff=parse(out/'restored.opl')
    if not all(k in gross and rec==gross[k] for k,rec in diff.items()):raise ValueError('overlay is not subset of parent closure')
    roots={k:v[-1] for k,v in gross.items() if k[0]=='r'}
    if not all(c[0]!='r' for cs in roots.values() for c in cs):raise ValueError('nested root')
    missing={c for v in gross.values() for c in v[-1] if c not in gross}
    closed=sum(all(c in gross and all(n in gross for n in gross[c][-1]) for c in children) for children in roots.values())
    def bins(keys):return dict(collections.Counter(k[0] for k in keys))
    if (len(roots),closed,bins(missing),bins(gross),bins(diff))!=(r['selected'],r['closed'],r['absent_from_national'],r['scoped_unique'],r['recovered_unique']):raise ValueError('claim/readback mismatch')
    return dict(roots=len(roots),closed=closed,missing=bins(missing),recovered=bins(diff),objects=bins(gross),check='libosmium OPL readback',native=False)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('out');print(json.dumps(verify(**vars(p.parse_args())),sort_keys=True))
