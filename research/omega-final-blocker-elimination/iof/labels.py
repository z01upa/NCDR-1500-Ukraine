"""Test explicit IL name cache against directed RD identity; never emits OEM labels."""
from collections import Counter
import hashlib,json,struct as s,sys
from pathlib import Path
from il_heads import logical

def label(raw):return raw.split(b'\0',1)[0]

def compare(rd,iof,il):
    n=s.unpack_from('<I',rd,86)[0]
    if len(rd)!=94+60*n or len(iof)!=94+6*n or len(il)<94:raise ValueError('size')
    names=[label(rd[k:k+36]) for k in range(118,len(rd),60)]
    c=Counter(); flags=Counter(); at=94
    for owner,(p,q) in enumerate(s.iter_unpack('<IH',iof[94:])):
        if not p:
            if not q&32768:raise ValueError('implicit flag')
            continue
        if p!=at or q&32768 or q<2:raise ValueError('explicit list')
        seen=set()
        for _ in range(q):
            if at+12>len(il):raise ValueError('record extent')
            target,k=s.unpack_from('<II',il,at)
            if target>=n or target==owner or target in seen:raise ValueError('target')
            seen.add(target)
            e=il.index(0,at+11)
            name=il[at+11:e]
            flags[tuple(il[at+8:at+11])]+=1
            c.update(total=1,empty=not name,exact_target=name==names[target],exact_owner=name==names[owner],
                     prefix_target=bool(name) and names[target].startswith(name),
                     only_target=name==names[target] and name!=names[owner],
                     mismatch_target=name!=names[target], shifted_rd=name==names[(target+1)%n])
            at=e+1
    if at!=len(il):raise ValueError('tail')
    return dict(counts=dict(c), tail_triplet_distinct=len(flags),
                top_tail_triplets=[[list(k),v] for k,v in flags.most_common(10)])
def run(dp):
    paths=[next(dp.glob('*.'+e)) for e in ('RD','IOF','IL')]
    return dict(region=paths[1].stem,sha256={p.suffix:hashlib.sha256(p.read_bytes()).hexdigest() for p in paths},
                **compare(paths[0].read_bytes(),logical(paths[1]),logical(paths[2])))
if __name__=='__main__':print(json.dumps([run(Path(x)) for x in sys.argv[1:]],indent=2))
