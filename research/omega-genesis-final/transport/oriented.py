"""Compare S5 copies; assign no traffic semantics to the observed masks."""
from collections import Counter, defaultdict
from pathlib import Path
import argparse,json
from tools import PARCEL_PROVENANCE_VALIDATOR as container
from tools.NCDR224_INDEPENDENT_VERIFIER import read


def normalized(mask, swapped):
    if swapped:
        return (mask & ~0x300) | ((mask & 0x100)<<1) | ((mask & 0x200)>>1)
    return mask


def assess(copies):
    direct=[]
    reverse=[]
    for origin,copy in copies:
        (direct if origin==0 else reverse).append(copy)
    if not direct or not reverse:
        return 'unpaired'
    if len(direct)!=1 or len(reverse)!=1:
        return 'ambiguous'
    (l,a,cat),(r,b,dog)=direct[0],reverse[0]
    return ('word_same' if l==r else 'word_diff',
            'mask_same' if a==b else 'mask_diff',
            'low_same' if cat==dog else 'low_diff')


def audit(path,limit):
    _,cat,boxes=container.table(path)
    n=len(boxes)
    indices=sorted({(i*n)//min(limit,n) for i in range(min(limit,n))}) if limit else range(n)
    masks,words,failures,comparisons=Counter(),Counter(),Counter(),Counter()
    coords=Counter()
    ext=[]
    for p in indices:
        try:
            row,blob=container.row_at(path,cat,p)
            g=read(container.inflate(blob,row['raw_size']))
        except ValueError as e:
            failures[str(e)]+=1
            continue
        coords.update(g['coordinates'][j] for j in g['nodes'])
        for e in g['edges']:
            f=e['flags']; w=e['length_word']
            masks['%04x'%(f&0x300)]+=1
            words['0' if w==0 else '1' if w==1 else '>1']+=1
            if sum(k for k,_ in e['ends'])==1:
                (fa,a),(fb,b)=e['ends']
                x=(g['secondary'] if fa else g['coordinates'])[a]
                y=(g['secondary'] if fb else g['coordinates'])[b]
                ext.append((x,y,fa,f,w))
    pairs=defaultdict(list)
    for x,y,fa,f,w in ext:
        if x==y or coords[x]!=1 or coords[y]!=1:
            comparisons['nonunique_or_unsampled_endpoint']+=1
            continue
        pair=tuple(sorted((x,y)))
        pairs[pair].append((int((y if fa else x)!=pair[0]),(w,normalized(f&0x300,x>y),f&0xff)))
    for cs in pairs.values():
        key=assess(cs)
        comparisons['/'.join(key) if isinstance(key,tuple) else key]+=1
    return dict(sha256=container.file_sha(path),blocks=n,sampled_blocks=len(indices),reader_failures=failures,
          masks=masks,words=words,foreign_records=len(ext),comparisons=comparisons,
          scope='Normalized stock S5 byte concordance, only unique sampled coordinate witnesses; not traffic or release proof')


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('--limit',type=int,default=257)
    p.add_argument('maps',type=Path,nargs='+')
    a=p.parse_args()
    print(json.dumps([audit(x,a.limit) for x in a.maps],sort_keys=True,indent=2))
