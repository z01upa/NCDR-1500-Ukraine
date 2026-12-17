"""Read-only hash-pinned EUZ comparison; no proprietary bytes or coordinates emitted."""
from collections import Counter, defaultdict
from pathlib import Path
import argparse
import hashlib
import json
from ncdr_mac.native_container import parts, inflate
from tools.NCDR224_INDEPENDENT_VERIFIER import read

def audit(path):
    raw=path.read_bytes()
    digest=hashlib.sha256(raw).hexdigest()
    if digest!='73446b326e83b96c4886a4d4406d24135705876616918e9768ae02aa53769e6e':
        raise ValueError('not the pinned stock fixture')
    _,rows,_,streams=parts(raw)
    heads,refs=defaultdict(list),defaultdict(list)
    for parcel,(row,stream) in enumerate(zip(rows,streams)):
        g=read(inflate(stream,row[-2]))
        tags=[]
        for ix in (1,3):
            b=g['sections'][ix]; a=defaultdict(list)
            for j in range(0,len(b),3): a[int.from_bytes(b[j:j+2],'little')].append(b[j+2])
            tags.append(a)
        for i in g['nodes']:
            heads[g['coordinates'][i]].append((parcel,i))
        for ordinal,e in enumerate(g['edges']):
            if sum(f for f,_ in e['ends'])!=1:
                continue
            foreign=next(i for f,i in e['ends'] if f)
            local=next(i for f,i in e['ends'] if not f)
            refs[g['coordinates'][local],g['secondary'][foreign]].append((parcel,local,ordinal,e['length_word'],e['flags']&~0x3000,e['opaque'],tuple(tags[0][local]),tuple(tags[1][foreign])))
    duplicate_groups=[v for v in heads.values() if len(v)>1]
    spatial,reverse,reverse_length=Counter(),Counter(),Counter()
    fields=defaultdict(Counter)
    for (s,t),rr in refs.items():
        for p,i,o,length,flags,op,s1,s3 in rr:
            # Spatial candidates exclude the source parcel. In this stock
            # image, each duplicated target XY only occurs in one parcel.
            cand={(q,j) for q,j in heads[t] if q!=p}
            if len(cand)<2:
                continue
            rev={(q,j) for q,j,o,l,*_ in refs.get((t,s),[]) if (q,j) in cand}
            n={(q,j) for q,j,o,l,*_ in refs.get((t,s),[]) if (q,j) in cand and l==length}
            checks={
              'masked_flags': lambda f,b,sx,tx:f==flags,
              'opaque_s5': lambda f,b,sx,tx:b==op,
              'source_s3_eq_target_s1': lambda f,b,sx,tx:s3==sx,
              'source_s3_eq_target_s1_nonempty': lambda f,b,sx,tx:bool(s3) and s3==sx,
              'all_three': lambda f,b,sx,tx:f==flags and b==op and s3==sx,
            }
            for name, pred in checks.items():
                h={(q,j) for q,j,o,l,f,b,sx,tx in refs.get((t,s),[])
                   if (q,j) in cand and l==length and pred(f,b,sx,tx)}
                fields[name][f"{len(n)}_before_{len(h)}_after"]+=1
            spatial[len(cand)]+=1
            reverse[len(rev)]+=1
            reverse_length[len(n)]+=1
    return dict(stock_sha256=digest,decoded_parcels=len(rows),
      duplicate_xy_head_groups=len(duplicate_groups),
      duplicate_groups_spanning_multiple_parcels=sum(len({p for p,i in v})>1 for v in duplicate_groups),
      external_s5_incidences_to_ambiguous_xy=sum(spatial.values()),
      distinct_candidate_target_heads_per_external_incidence=dict(xy=spatial,reverse_xy=reverse,reverse_xy_equal_s5_length=reverse_length),
      empirical_byte_field_tests=fields,
      grouping='For each external S5 edge incidence: unique candidate (target parcel, target S4 head ordinal), not candidate edge count.',
      interpretation='Static evidence only; no runtime selection mechanism inferred.',release='NO_GO')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('stock_mp0',type=Path)
    print(json.dumps(audit(p.parse_args().stock_mp0),sort_keys=True,indent=2))
