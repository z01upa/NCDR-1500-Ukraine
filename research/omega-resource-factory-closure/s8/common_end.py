"""Held-out S8 common-start/common-end test. No navigation semantics."""
from pathlib import Path
from collections import Counter, defaultdict
import hashlib, json, sys
from signed_boundary import fields, section, parts, inflate, read

def compare(rows, edges):
    groups = defaultdict(list)
    for i, tag, rd, word in rows:
        if tag or not 0 <= i < len(edges):
            raise ValueError("edge")
        a,b,f,h,d = fields(word)
        if f or not d or (a==3)==(b==3):
            continue
        (fr,u),(to,v) = edges[i]["ends"]
        if fr or to or u==v:
            continue
        for endpoint,node in enumerate((u,v)):
            groups[rd,node,min(a,b)].append((endpoint,i,a,h,d))
    totals = Counter()
    for (_,_,mode), group in groups.items():
        if len(group)!=2:
            continue
        (p,i,a,h,d),(q,j,b,k,e) = group
        if p!=q or i==j or d*e>=0:
            continue
        prefix = ("end" if p else "start")+(" same" if a==b else " mirrored")
        gap = ((k+e)-(h+d) if p else k-h)*(1 if e>0 else -1)*(-1 if p else 1)
        step = 1 if mode==2 else 2
        totals[prefix+" total"] += 1
        if gap==step:
            totals[prefix+" exact"] += 1
        if gap==-step:
            totals[prefix+" opposite"] += 1
    return totals

def run(path):
    raw = path.read_bytes()
    _,cat,_,streams = parts(raw)
    counts = Counter()
    for i in range(4608,5120):
        buf = inflate(streams[i],cat[i][5])
        counts.update(compare(section(buf),read(buf)["edges"]))
    return dict(reference=path.name, sha256=hashlib.sha256(raw).hexdigest(), counts=counts, native=False)

if __name__=="__main__":
    print(json.dumps([run(Path(p)) for p in sys.argv[1:]],indent=2,sort_keys=True))

