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
        for i in g['nodes']:
            heads[g['coordinates'][i]].append((parcel,i))
        for ordinal,e in enumerate(g['edges']):
            if sum(f for f,_ in e['ends'])!=1:
                continue
            foreign=next(i for f,i in e['ends'] if f)
            local=next(i for f,i in e['ends'] if not f)
            refs[g['coordinates'][local],g['secondary'][foreign]].append((parcel,local,ordinal,e['length_word']))
    duplicate_groups=[v for v in heads.values() if len(v)>1]
    spatial,reverse,reverse_length=Counter(),Counter(),Counter()
    for (s,t),rr in refs.items():
        for p,i,o,length in rr:
            # Spatial candidates exclude the source parcel. In this stock
            # image, each duplicated target XY only occurs in one parcel.
            cand={(q,j) for q,j in heads[t] if q!=p}
            if len(cand)<2:
                continue
            rev={(q,j) for q,j,o,l in refs.get((t,s),[]) if (q,j) in cand}
            n={(q,j) for q,j,o,l in refs.get((t,s),[]) if (q,j) in cand and l==length}
            spatial[len(cand)]+=1
            reverse[len(rev)]+=1
            reverse_length[len(n)]+=1
    return dict(stock_sha256=digest,decoded_parcels=len(rows),
      duplicate_xy_head_groups=len(duplicate_groups),
      duplicate_groups_spanning_multiple_parcels=sum(len({p for p,i in v})>1 for v in duplicate_groups),
      external_s5_incidences_to_ambiguous_xy=sum(spatial.values()),
      distinct_candidate_target_heads_per_external_incidence=dict(xy=spatial,reverse_xy=reverse,reverse_xy_equal_s5_length=reverse_length),
      grouping='For each external S5 edge incidence: unique candidate (target parcel, target S4 head ordinal), not candidate edge count.',
      interpretation='Static evidence only; no runtime selection mechanism inferred.',release='NO_GO')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('stock_mp0',type=Path)
    print(json.dumps(audit(p.parse_args().stock_mp0),sort_keys=True,indent=2))
