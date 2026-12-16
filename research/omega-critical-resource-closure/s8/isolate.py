"""Can branching or edge multiplicity alone explain reverse-step S8 seams?"""
import hashlib,json,sys
from pathlib import Path
from collections import Counter,defaultdict
from s8_fields import fields,section,parts,inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read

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
        if gap!=-step:continue
        same=sorted((h,h+d))==sorted((k,k+e))
        yield (degree[n]==2, multiplicity[i]==multiplicity[j]==1, x!=y, not same), (n,o,r)

def check(path):
    raw=path.read_bytes()
    _,cat,_,streams=parts(raw)
    result={}
    for mirror,lo in [(False,3072),(True,4608)]:
        counts=Counter();witness=[]
        for parcel in range(lo,lo+512):
            data=inflate(streams[parcel],cat[parcel][5])
            for flags,key in classify(list(section(data)),read(data)["edges"],mirror):
                counts["all"]+=1
                if flags[0]:counts["degree_two"]+=1
                if all(flags):witness.append([parcel,*key])
        counts["strict"]=len(witness)
        result[str(lo)]=dict(counts=counts,strict_digest=hashlib.sha256(json.dumps(witness).encode()).hexdigest())
    return dict(source=hashlib.sha256(raw).hexdigest(),windows=result)

if __name__=="__main__":
    out={Path(p).name:check(Path(p)) for p in sys.argv[1:]}
    for name,a,b in [('BNLZ',52,12),('CEZ',67,23),('SCZ',24,8)]:
        rows=out[name+'.MP0']['windows']
        if (rows['3072']['counts']['all'],rows['4608']['counts']['all'])!=(a,b):raise ValueError('prior cohort mismatch')
    print(json.dumps(out,sort_keys=True,indent=2))
    if out!=json.loads(Path(__file__).with_name('ISOLATE.json').read_text()):
        raise ValueError("reference or strict cohort changed")
