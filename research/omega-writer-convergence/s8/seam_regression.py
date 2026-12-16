"""Pin the actual 143 stock counterexamples, without emitting address values."""
import hashlib,json,sys
from pathlib import Path
from collections import Counter,defaultdict
from signed_boundary import fields,section,parts,inflate,read,join

def trace(buf,parcel,source,counts):
    edges=read(buf)['edges']; rows=list(section(buf)); groups=defaultdict(list)
    for idx,(edge,tag,rd,w) in enumerate(rows):
        a,b,f,h,d=fields(w)
        if f or not d or (a==3)==(b==3):continue
        (fr,u),(to,v)=edges[edge]['ends']
        if fr or to or u==v:continue
        groups[rd,a,b,u].append((0,idx))
        groups[rd,a,b,v].append((1,idx))
    out=[]
    for (rd,a,b,node),g in groups.items():
        if len(g)!=2 or sum(k for k,_ in g)!=1:continue
        (_,i),(_,j)=sorted(g)
        if rows[i][0]==rows[j][0]:continue
        _,_,_,h,d=fields(rows[i][3]); _,_,_,k,e=fields(rows[j][3])
        if d*e<=0:continue
        step=1 if min(a,b)==2 else 2
        if (k+e)-h!=(step if d>0 else -step):continue
        counts.update(same_start=int(h==k),same_end=int(h+d==k+e),identical=int(h==k and d==e))
        witness=[source,parcel,node,i,j,rows[i],rows[j]]
        out.append(hashlib.sha256(json.dumps(witness,separators=(',',':')).encode()).hexdigest())
    ref=join(rows,edges)
    if len(out)!=sum(n for k,n in ref.items() if k.endswith(':stored_opposite')):raise ValueError('independent extraction mismatch')
    return out

def result(p,counts):
    raw=p.read_bytes(); sha=hashlib.sha256(raw).hexdigest()
    _,cat,_,streams=parts(raw); hashes=[]
    for i in range(3072,3584):hashes.extend(trace(inflate(streams[i],cat[i][5]),i,sha,counts))
    if len(hashes)!=len(set(hashes)):raise ValueError('duplicate identity')
    return len(hashes),hashlib.sha256(''.join(sorted(hashes)).encode()).hexdigest()

EXPECTED={'BNLZ.MP0':(52,'490bc6acf294ca102108ae45f127efd97ef17c5a62e89cb088b162ef2b2263a5'),
          'CEZ.MP0':(67,'a78be2381f036eef1be120a085711b341524cdb203b6701aca5c91f6a0bec14d'),
          'SCZ.MP0':(24,'b29230c7af600293fc1940f4dff818c58ec5ad9a3adf8b154454b8b98097b7c6')}
if __name__=='__main__':
    counts=Counter()
    actual={Path(p).name:result(Path(p),counts) for p in sys.argv[1:]}
    if len(sys.argv)!=4 or actual!=EXPECTED:raise ValueError('wrong 143-case set')
    if counts!=Counter(same_start=48,same_end=45,identical=27):raise ValueError('interval controls')
    print(json.dumps(dict(stock=actual,interval_counts=counts,counterexamples_after_exact_duplicates=116),indent=2,sort_keys=True))
