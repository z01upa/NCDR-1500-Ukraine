"""Does city preference transfer to unseen categories at the same XY and city set?"""
from collections import defaultdict,Counter
from pathlib import Path
from hashlib import sha256
import sys,json

def evaluate(groups):
    train={}; tests=defaultdict(list)
    for code,primary,second in groups:
        for xy,cities in primary.items():
            if len(cities)<2:continue
            kept=second.get(xy,set())
            if not kept<=cities:raise ValueError('foreign city')
            k=(xy,tuple(sorted(cities)))
            if code==8231:
                if len(kept)!=1:raise ValueError('ambiguous reference')
                train[k]=next(iter(kept))
            else: tests[k].append(kept)
    result=Counter()
    for k,ref in train.items():
        if k not in tests:continue
        result['matched_locations']+=1
        for observed in tests[k]:
            result['other_categories']+=1
            ok=observed=={ref}
            result['same' if ok else 'different']+=1
            if ref!=k[1][0]:result['nonminimum_same' if ok else 'nonminimum_different']+=1
    return dict(result)

def groups(raw):
    from pdx_inspect import inflate,FIELDS,CAT,string,INDEX,row,require
    d,_=inflate(raw)
    h=FIELDS.unpack_from(d,94)
    p=h[7]; seen=set()
    for _ in range(h[6]):
        _,p=string(d,p,h[9]);c=CAT.unpack_from(d,p);p+=CAT.size
        require(c[0] not in seen,'duplicate category')
        seen.add(c[0])
        sections=[]
        for start,base,end,n,rel in ((h[9],h[11],h[13],c[2],c[3]),(h[13],h[15],len(d),c[8],c[9])):
            require(rel%12==0 and start+rel+12*n<=base,'index')
            pairs=defaultdict(set)
            for i in range(start+rel,start+rel+12*n,12):
                _,count,q=INDEX.unpack_from(d,i)
                limit=base+INDEX.unpack_from(d,i+12)[2] if i+12<base else end
                q+=base
                require(base<=q<limit<=end and 0<count<=(limit-q)//32,'span')
                for _ in range(count):
                    r,q=row(d,q,limit)
                    pairs[r.x,r.y].add(r.city_key)
                require(q==limit,'bucket')
            sections.append(pairs)
        yield c[0],*sections
    require(p==h[9] and 8231 in seen,'catalogue')

if __name__=='__main__':
    out={}
    for path in map(Path,sys.argv[1:]):
        raw=path.read_bytes()
        out[path.name]=dict(sha256=sha256(raw).hexdigest(),**evaluate(groups(raw)))
    print(json.dumps(out,indent=2,sort_keys=True))
