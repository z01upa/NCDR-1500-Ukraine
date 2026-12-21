"""Independent source origin check; pyosmium ID filter; no osmium command or OPL writer parser."""
import argparse, hashlib, json, collections
from pathlib import Path
import osmium
def signature(e):
    k=e.type_str()
    if not e.visible:raise ValueError('deleted object')
    h=(e.version,e.timestamp.isoformat(),e.changeset,e.uid,e.user,tuple(sorted((t.k,t.v) for t in e.tags)))
    if k=='n':children=();content=(e.location.x,e.location.y)
    elif k=='w':children=tuple(('n',n.ref) for n in e.nodes);content=()
    else:children=tuple((m.type,m.ref) for m in e.members);content=tuple(m.role for m in e.members)
    return h,children,content
def objects(p, wanted=None):
    proc=osmium.FileProcessor(str(p))
    if wanted is not None:proc=proc.with_filter(osmium.filter.IdFilter(set(i for _,i in wanted)))
    res={}
    for e in proc:
        k=(e.type_str(),e.id)
        if wanted is not None and k not in wanted:continue
        if k in res:raise ValueError('duplicate')
        res[k]=signature(e)
    return res
def run(national,region,dirs):
    scopes=[];wanted=set()
    for d in dirs:
        d=Path(d);r=json.loads((d/'receipt.json').read_bytes())
        x=objects(d/'scoped-closure.opl');restored=objects(d/'restored.opl')
        relevant=set(x)|{child for rec in x.values() for child in rec[1]}
        scopes.append((r,x,restored,relevant));wanted.update(relevant)
    for p,key in [(national,'national_sha256'),(region,'region_sha256')]:
        with open(p,'rb') as f: actual=hashlib.file_digest(f,'sha256').hexdigest()
        if any(r[key]!=actual for r,*_ in scopes):raise ValueError('source pin mismatch')
    actual=objects(national,wanted);local=objects(region,wanted)
    summaries=[]
    for r,x,restored,scope in scopes:
        expected={k:actual[k] for k in scope if k in actual}
        if x!=expected or restored!={k:v for k,v in x.items() if k not in local}:raise ValueError('wrong closure or wrong restored set')
        if any(v!=local[k] for k,v in x.items() if k in local):raise ValueError('wrong local object')
        summaries.append(dict(scope=r['scope'],typed_ids_checked=len(scope),objects_checked=len(x),
         missing_in_country=len(scope-set(actual)),recovered_objects_checked=len(restored)))
    return dict(method='separate pyosmium reads, C-level ID filter on union of both exact input files; ordered refs and roles, tags, all exposed metadata and E7 coordinates compared',scopes=summaries)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('national');p.add_argument('region');p.add_argument('dirs',nargs='+')
    print(json.dumps(run(**vars(p.parse_args())),indent=2))
