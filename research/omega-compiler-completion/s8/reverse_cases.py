"""Compare mirrored S8 reverse-step intervals. No native semantics.
Run with project root and evidence/omega-final-execution/address on PYTHONPATH,
passing BNLZ.MP0 CEZ.MP0 SCZ.MP0 in that order. Only case hashes leave the test.
"""
from pathlib import Path
from collections import Counter, defaultdict
import hashlib, json, sys
from s8_fields import fields, section, parts, inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read

def compare(rows, edges, source, parcel):
    groups = defaultdict(list)
    for ordinal, (i, tag, rd, word) in enumerate(rows):
        if tag or not 0 <= i < len(edges):
            raise ValueError("edge")
        a,b,f,h,d = fields(word)
        if f or not d or (a==3)==(b==3):
            continue
        (fr,u),(to,v) = edges[i]["ends"]
        if fr or to or u==v:
            continue
        for endpoint,node in enumerate((u,v)):
            groups[rd,node,min(a,b)].append((endpoint,i,a,h,d,ordinal,word,(v,u)[endpoint]))
    for key, group in groups.items():
        if len(group)!=2:
            continue
        (p,i,a,h,d,_,_,x),(q,j,b,k,e,_,_,y) = group
        if p!=q or i==j or d*e>=0 or a==b:
            continue
        gap = ((k+e)-(h+d) if p else k-h)*(1 if e>0 else -1)*(-1 if p else 1)
        step = 1 if key[2]==2 else 2
        if gap != -step:
            continue
        shape = ("identical" if sorted((h,h+d)) == sorted((k,k+e)) else
                 "both_longer" if min(abs(d),abs(e)) > step else "other")
        digest = hashlib.sha256(json.dumps([source,parcel,key,group],separators=(',',':')).encode()).hexdigest()
        yield digest,shape,x==y

def run(path):
    raw = path.read_bytes()
    source = hashlib.sha256(raw).hexdigest()
    _,cat,_,streams = parts(raw)
    cases = {}
    for i in range(4608,5120):
        buf = inflate(streams[i],cat[i][5])
        for digest, shape, parallel in compare(section(buf),read(buf)["edges"],source,i):
            if digest in cases:
                raise ValueError('duplicate case')
            cases[digest]=shape+('_parallel' if parallel else '_distinct_far_nodes')
    return dict(reference=path.name,sha256=source,counts=Counter(cases.values()),cases=cases,native=False)

if __name__=="__main__":
    results = [run(Path(p)) for p in sys.argv[1:]]
    if [len(r['cases']) for r in results] != [12,23,8]:
        raise SystemExit('reverse sample mismatch')
    out = Path(__file__).with_name('REVERSE.json')
    if out.exists() and json.loads(out.read_text()) != results:
        raise SystemExit('reverse digest regression')
    print(json.dumps(results,sort_keys=True,indent=2))
