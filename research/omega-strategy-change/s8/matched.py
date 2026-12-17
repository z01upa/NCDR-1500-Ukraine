"""Extend the pinned strict-edge join with forward controls, never change the sample."""
import hashlib,json,sys
from pathlib import Path
from collections import Counter,defaultdict
from s8_fields import fields,section,parts,inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read

def feature(d,e,step):
    return min(abs(d),abs(e))==step
def classify(rows,edges,mirror):
    degree=Counter(node for edge in edges for foreign,node in edge["ends"] if not foreign)
    multiplicity=Counter(r[0] for r in rows)
    groups=defaultdict(list)
    for ord_,(i,tag,rd,w) in enumerate(rows):
        if tag or not 0<=i<len(edges): raise ValueError("invalid S8 reference")
        a,b,flag,h,d=fields(w)
        if flag or not d or (a==3)==(b==3):continue
        (fr,u),(to,v)=edges[i]["ends"]
        if fr or to or u==v:continue
        for p,n in enumerate((u,v)):
            key=(rd,min(a,b) if mirror else (a,b),n)
            groups[key].append((p,i,a,h,d,ord_,(v,u)[p]))
    for (_,_,n),g in groups.items():
        if len(g)!=2:continue
        (p,i,a,h,d,o,x),(q,j,b,k,e,r,y)=sorted(g)
        if i==j or (p==q)!=mirror or (a!=b)!=mirror or (d*e<0)!=mirror:continue
        mode=min(fields(rows[o][-1])[:2])
        step=1 if mode==2 else 2
        # Difference between the two seam endpoints in numerical travel order.
        gap=(h+p*d-k-q*e)*(1 if d>0 else -1)*(-1 if p else 1)
        if abs(gap)!=step:continue
        same=sorted((h,h+d))==sorted((k,k+e))
        yield mode, gap<0, feature(d,e,step), edges[i]["flags"]==edges[j]["flags"], (degree[n]==2, multiplicity[i]==multiplicity[j]==1, x!=y, not same), (n,o,r)

def check(path,pin):
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=pin['source']:raise ValueError('input')
    _,cat,_,streams=parts(raw)
    result={}
    for mirror,lo in [(False,3072),(True,4608)]:
        groups=defaultdict(Counter);witness=[]
        for parcel in range(lo,lo+512):
            data=inflate(streams[parcel],cat[parcel][5])
            for mode,reverse,minimum,equal,flags,key in classify(list(section(data)),read(data)["edges"],mirror):
                if not all(flags):continue
                if reverse:witness.append([parcel,*key])
                group=groups[mode]
                label='reverse' if reverse else 'forward'
                group[label]+=1
                group[label+'_minimum']+=int(minimum)
                group[label+'_same_flags']+=int(equal)
        if hashlib.sha256(json.dumps(witness).encode()).hexdigest()!=pin['windows'][str(lo)]['strict_digest']:
            raise ValueError('strict witness drift')
        result[str(lo)]={mode:g for mode,g in groups.items() if g['reverse']}
    return result
if __name__=='__main__':
    pin=json.loads(Path(sys.argv[1]).read_text())
    result={p.name:check(p,pin[p.name]) for p in map(Path,sys.argv[2:])}
    if set(result)!=set(pin): raise ValueError('incomplete')
    print(json.dumps(result,sort_keys=True,indent=2))
