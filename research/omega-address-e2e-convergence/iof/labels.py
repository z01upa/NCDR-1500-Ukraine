"""Test explicit IL name cache against directed RD identity; never emits OEM labels."""
from collections import Counter
import hashlib,json,struct as s,sys
from pathlib import Path
from il_heads import logical

def label(raw):return raw.split(b'\0',1)[0]

def target_stem_profile(name, stem):
    return bool(stem) and (name == stem or name.startswith(stem + b" "))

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
        seen=set(); previous=None
        for _ in range(q):
            if at+12>len(il):raise ValueError('record extent')
            target,k=s.unpack_from('<II',il,at)
            if target>=n or target==owner or target in seen:raise ValueError('target')
            seen.add(target)
            e=il.index(0,at+11)
            name=il[at+11:e]
            if previous is not None:
                pn,pt,pk=previous
                c.update(adjacent=1, label_descent=pn>name, target_descent=pt>target,
                         key_descent=pk>k, equal_label=pn==name, equal_label_target_descent=pn==name and pt>target)
            previous=(name,target,k)
            c.update(target_stem_plus_space=bool(names[target]) and name.startswith(names[target]+b' '),
                     shifted_stem_plus_space=bool(names[(target+1)%n]) and name.startswith(names[(target+1)%n]+b' '))
            flags[tuple(il[at+8:at+11])]+=1
            c.update(total=1,empty=not name,exact_target=name==names[target],exact_owner=name==names[owner],
                     prefix_target=bool(name) and names[target].startswith(name),
                     only_target=name==names[target] and name!=names[owner],
                     mismatch_target=name!=names[target], shifted_rd=name==names[(target+1)%n])
            at=e+1
    if at!=len(il):raise ValueError('tail')
    return dict(counts=dict(c), tail_triplet_distinct=len(flags),
                top_tail_triplets=[[list(k),v] for k,v in flags.most_common(10)])
def validate_profile(result):
    counts=result["counts"]
    if counts.get("exact_target",0)+counts.get("target_stem_plus_space",0)!=counts["total"]:
        raise ValueError("IL label does not preserve its target RD stem")

def run(dp):
    paths=[next(dp.glob('*.'+e)) for e in ('RD','IOF','IL')]
    return dict(region=paths[1].stem,sha256={p.suffix:hashlib.sha256(p.read_bytes()).hexdigest() for p in paths},
                **compare(paths[0].read_bytes(),logical(paths[1]),logical(paths[2])))
if __name__=='__main__':
    out=[run(Path(x)) for x in sys.argv[1:]]
    for r in out:validate_profile(r)
    print(json.dumps(out,indent=2))
