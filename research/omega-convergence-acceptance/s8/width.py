"""Held-out differential of signed8 vs signed10 on the same directed seams."""
import hashlib,json,sys
from pathlib import Path
from collections import Counter, defaultdict

def narrow(d):
    return ((d + 128) % 256) - 128

def classify(g, counts):
    if len(g)!=2: return
    (s,i,h,d),(t,j,k,e)=sorted(g)
    if s!=0 or t!=1 or i==j or narrow(e)==e: return
    counts['eligible']+=1
    wide=abs(h-(k+e)); small=abs(h-(k+narrow(e)))
    counts['wide_quieter' if wide<small else 'narrow_quieter' if small<wide else 'tie']+=1
    counts['wide_gap2']+=wide==2
    counts['narrow_gap2']+=small==2

def run(path,lo,hi):
    from s8_fields import fields,section,parts,inflate
    from tools.NCDR224_INDEPENDENT_VERIFIER import read
    raw=path.read_bytes()
    _,catalog,_,streams=parts(raw)
    if not 0<=lo<hi<=len(catalog):raise ValueError('scope')
    count=Counter()
    for index in range(lo,hi):
        buf=inflate(streams[index],catalog[index][5]); records=list(section(buf))
        if not any(narrow(fields(w)[4])!=fields(w)[4] for _,_,_,w in records):continue
        edges=read(buf)['edges']
        g=defaultdict(list)
        for i,tag,rd,w in records:
            if tag or not 0<=i<len(edges):raise ValueError('bad edge')
            a,b,flag,h,d=fields(w)
            if flag or d==0 or not ((a==3 and b<2) or (b==3 and a<2)):continue
            (x,u),(y,v)=edges[i]['ends']
            if x or y or u==v:continue
            g[rd,a,b,u].append((0,i,h,d))
            g[rd,a,b,v].append((1,i,h,d))
        for group in g.values():classify(group,count)
    return dict(name=path.name,sha256=hashlib.sha256(raw).hexdigest(),parcel_range=[lo,hi],counts=count,native=False)

if __name__=='__main__':
    print(json.dumps([run(Path(p),int(sys.argv[1]),int(sys.argv[2])) for p in sys.argv[3:]],indent=2,sort_keys=True))

